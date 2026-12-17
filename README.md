# Indigo

> A high-performance, end-to-end encrypted peer-to-peer file transfer tool.  
> Indigo is a file transfer program for local networks, it detects available devices in each available network  
> and can send selected files to these peers, fast and securely.

## Current Status: Under Active Debugging ⚠️
**This project is still in development. There is no official release, just yet!**  
**Expected release: July 2027**  
### DO NOT RELY ON INDIGO TO TRANSFER SENSITIVE DATA!
Even if you manage to compile the project yourself, do NOT use it with sensitive data.
The project is in active debugging. Thus, it cannot be trusted that it is secure.
  
The project's core is complete, but needs further testing.
There is no UI. But we aim to release GUI and TUI versions, while both will have a CLI.

NOTE: the GUI version will be the first release.  
NOTE: the Windows version may have more bugs than the Linux one.  
NOTE: the Windows version release, for technical reasons, will be delayed further.
  
## Building and Compiling

**Currently, there is no official release!**

**However, if one wants to compile the project in its current state.  
Usage of CMake is the recommended way.**

### WINDOWS
It is recommended that a **MinGW UCRT64** environment is used, as the project relies on pthread for  
multi-threading functionality.  
**USE GCC or Clang and NOT MSVC!**

### BUILD (OS independent)
#### Dependencies
Supported compilers: **GCC** 8+ , **Clang** 6+  
Build system: **CMake** 3.7+  
Libraries: **libsodium** 1.0.15+ **glib** 2.56+  

#### Build
1. Make sure that the **libsodium** and **glib-2.0** development packages are installed on your system.

2. Clone this repository
```
git clone https://github.com/LolosKonstantinos/indigo.git
```
3. Inside the cloned directory make a build directory and move inside it
```
cd indigo && mkdir build && cd build
```
4. Initialize CMake
```
cmake -S .. -B .
```
5. Build the project
```
cmake --build .
```
6. All binaries can be found inside the bin directory inside the build directory

## Installation
The recommended installation path is 
~~~
~/.local/share/indigo
~~~
However, any installation path should work,  
as Indigo stores minimal files, located in the same directory as the executable file.

All you need to do is place all executables and shared libraries in the same directory.

**NOTE:** As of now there are no helper scripts to facilitate installation, like desktop entries and addition to PATH.  

## License

[MIT](https://codeberg.org/Konstantinos_Lolos/indigo/src/branch/master/LICENSE)
