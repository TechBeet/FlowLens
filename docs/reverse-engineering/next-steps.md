# Next Steps for netfilter2.sys Dynamic Analysis

## Prerequisites
1. **Install HTTP Debugger Pro** (https://www.httpdebugger.com/)
2. **Start the capture service** (this loads `netfilter2.sys`)

## Verification Commands
Once installed and running, run these to confirm driver is loaded:

```powershell
# Check service status
sc query aswstm

# Check registry
reg query "HKLM\SYSTEM\CurrentControlSet\Services\aswstm"

# Check driver in memory
driverquery | findstr /i "netfilter"
```

## Expected Results
- `sc query aswstm` → `STATE : 4 RUNNING`
- Registry key exists with `ImagePath` pointing to `drv2\x64\netfilter2.sys`
- `driverquery` shows `netfilter2` in the list

## Once Verified
I will:
1. Use REA MCP server to dynamically analyze the loaded driver
2. Validate IOCTL handling via `DeviceIoControl(\\.\CtrlSM, ...)`
3. Document runtime behavior of WFP callouts
4. Update `netfilter2-sys.md` with dynamic analysis findings