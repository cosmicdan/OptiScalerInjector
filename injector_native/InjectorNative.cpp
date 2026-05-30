/*
 * Copyright (C) 2014 Patrick Mours
 * SPDX-License-Identifier: BSD-3-Clause
 * Additional (C) Daniel "CosmicDan" Connolly with following changes:
 *  - Removed ReShade-specific stuff
 */

#include <stdio.h>
#include <stdlib.h>
#include <Windows.h>
#include <sddl.h>
#include <AclAPI.h>
#include <TlHelp32.h>
#include <filesystem>

struct loading_data
{
	WCHAR load_path[MAX_PATH] = L"";
	decltype(&GetLastError) GetLastError = nullptr;
	decltype(&LoadLibraryW) LoadLibraryW = nullptr;
	decltype(&SetEnvironmentVariableW) SetEnvironmentVariableW = nullptr;
};

struct scoped_handle
{
	HANDLE handle;

	scoped_handle() :
		handle(INVALID_HANDLE_VALUE) {}
	scoped_handle(HANDLE handle) :
		handle(handle) {}
	scoped_handle(scoped_handle &&other) :
		handle(other.handle) {
		other.handle = NULL;
	}
	~scoped_handle() { if (handle != NULL && handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }

	operator HANDLE() const { return handle; }

	HANDLE *operator&() { return &handle; }
	const HANDLE *operator&() const { return &handle; }
};

static void update_acl_for_uwp(LPWSTR path)
{
	OSVERSIONINFOEX verinfo_windows7 = { sizeof(OSVERSIONINFOEX), 6, 1 };
	const bool is_windows7 = VerifyVersionInfo(&verinfo_windows7, VER_MAJORVERSION | VER_MINORVERSION,
		VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL), VER_MINORVERSION, VER_EQUAL)) != FALSE;
	if (is_windows7)
		return; // There is no UWP on Windows 7, so no need to update DACL

	PACL old_acl = nullptr, new_acl = nullptr;
	PSECURITY_DESCRIPTOR sd = nullptr;
	SECURITY_INFORMATION siInfo = DACL_SECURITY_INFORMATION;

	// Get the existing DACL for the file
	if (GetNamedSecurityInfo(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old_acl, nullptr, &sd) != ERROR_SUCCESS)
		return;

	// Get the SID for 'ALL_APPLICATION_PACKAGES'
	PSID sid = nullptr;
	if (ConvertStringSidToSid(TEXT("S-1-15-2-1"), &sid))
	{
		EXPLICIT_ACCESS access = {};
		access.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE;
		access.grfAccessMode = SET_ACCESS;
		access.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
		access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
		access.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
		access.Trustee.ptstrName = reinterpret_cast<LPTCH>(sid);

		// Update the DACL with the new entry
		if (SetEntriesInAcl(1, &access, old_acl, &new_acl) == ERROR_SUCCESS)
		{
			SetNamedSecurityInfo(path, SE_FILE_OBJECT, siInfo, NULL, NULL, new_acl, NULL);
			LocalFree(new_acl);
		}

		LocalFree(sid);
	}

	LocalFree(sd);
}

static DWORD WINAPI loading_thread_func(loading_data *arg)
{
	if (arg->LoadLibraryW(arg->load_path) == NULL)
		return arg->GetLastError();
	return ERROR_SUCCESS;
}

std::wstring get_exe_name()
{
	std::vector<wchar_t> buffer(MAX_PATH);
	GetModuleFileNameW(NULL, buffer.data(), buffer.size());
	std::filesystem::path fullPath(buffer.data());
	return fullPath.stem();
}

int wmain(int argc, wchar_t *argv[])
{
	if (argc != 3)
	{
		wprintf(L"Usage: %s <exe-name> <dll-to-inject>\n", get_exe_name().c_str());
		return 0;
	}

	// Ensure the DLL exists
	if (!std::filesystem::exists(argv[2]))
	{
		wprintf(L"DLL not found: %s \n", argv[2]);
		return ERROR_FILE_NOT_FOUND;
	}
	
	// Verify DLL can be read
	loading_data arg;
	wcscpy_s(arg.load_path, argv[2]);
	if (GetFileAttributesW(arg.load_path) == INVALID_FILE_ATTRIBUTES)
	{
		wprintf(L"Unable to read DLL at \"%s\", permission issue?\n", arg.load_path);
		return ERROR_FILE_INVALID;
	}
	// Make sure the DLL has permissions set up for 'ALL_APPLICATION_PACKAGES'
	update_acl_for_uwp(arg.load_path);

	// Attach to running process by PID
	DWORD pid = wcstoul(argv[1], nullptr, 0);

	if (pid == 0)
	{
		const wchar_t *name = wcsrchr(argv[1], L'\\');
		if (name)
			name++; // Path separator in the argument, skip to the file name part
		else
			name = argv[1]; // No path separator in the argument, this is a file name

		wprintf(L"Waiting for a '%s' process to spawn ...\n", name);

		// Wait for a process with the target name to spawn
		while (!pid)
		{
			const scoped_handle snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

			PROCESSENTRY32W process = { sizeof(process) };
			for (BOOL next = Process32FirstW(snapshot, &process); next; next = Process32NextW(snapshot, &process))
			{
				if (_wcsicmp(process.szExeFile, name) == 0)
				{
					pid = process.th32ProcessID;
					break;
				}
			}

			Sleep(1); // Sleep a bit to not overburden the CPU
		}

		wprintf(L"Found a matching process with PID %lu! Injecting... ", pid);

		// Wait just a little bit for the application to initialize
		Sleep(50);
	}

	// Open target application process
	const scoped_handle remote_process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);
	if (remote_process == nullptr)
	{
		wprintf(L"\nFailed to open target application process!\n");
		return GetLastError();
	}

	// This happens to work because kernel32.dll is always loaded to the same base address, so the address of 'LoadLibrary' is the same in the target application and the current one
	arg.GetLastError = GetLastError;
	arg.LoadLibraryW = LoadLibraryW;
	arg.SetEnvironmentVariableW = SetEnvironmentVariableW;

	const auto loading_thread_func_size = 256; // An estimate of the size of the 'loading_thread_func' function
	const auto load_param = VirtualAllocEx(remote_process, nullptr, loading_thread_func_size + sizeof(arg), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	const auto loading_thread_func_address = static_cast<LPBYTE>(load_param) + sizeof(arg);

	// Write thread entry point function and 'LoadLibrary' call argument to target application
	if (load_param == nullptr
		|| !WriteProcessMemory(remote_process, load_param, &arg, sizeof(arg), nullptr)
		|| !WriteProcessMemory(remote_process, loading_thread_func_address, loading_thread_func, loading_thread_func_size, nullptr)
		)
	{
		wprintf(L"\nFailed to allocate and write 'LoadLibrary' argument in target application!\n");
		return GetLastError();
	}

	// Execute 'LoadLibrary' in target application
	const scoped_handle load_thread = CreateRemoteThread(remote_process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(loading_thread_func_address), load_param, 0, nullptr);
	if (load_thread == nullptr)
	{
		wprintf(L"\nFailed to execute 'LoadLibrary' in target application!\n");
		return GetLastError();
	}

	// Wait for loading to finish and clean up parameter memory afterwards
	WaitForSingleObject(load_thread, INFINITE);
	VirtualFreeEx(remote_process, load_param, 0, MEM_RELEASE);

	// Thread thread exit code will contain the module handle
	if (DWORD exit_code;
		GetExitCodeThread(load_thread, &exit_code) &&
		exit_code == ERROR_SUCCESS)
	{
		wprintf(L"Succeeded!\n");
		return 0;
	}
	else
	{
		wprintf(L"\nFailed to load DLL within target application, error code 0x%x.\n", exit_code);
		return exit_code;
	}
}
