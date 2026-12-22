
ulong sqlite3AuthCheck(long *param_1)

{
  long lVar1;
  ulong uVar2;
  
  lVar1 = *param_1;
  if (*(code **)(lVar1 + 0x1f0) == (code *)0x0) {
    return 0;
  }
  if ((*(char *)(lVar1 + 0xc5) != '\0') || (*(char *)((long)param_1 + 0x10c) != '\0')) {
    return 0;
  }
  uVar2 = (**(code **)(lVar1 + 0x1f0))(*(undefined8 *)(lVar1 + 0x1f8));
  if ((int)uVar2 == 1) {
    sqlite3ErrorMsg(param_1,"not authorized");
    *(undefined4 *)(param_1 + 3) = 0x17;
  }
  else {
    if ((uVar2 & 0xfffffffd) == 0) {
      return uVar2;
    }
    sqlite3ErrorMsg(param_1,"authorizer malfunction");
    *(undefined4 *)(param_1 + 3) = 1;
  }
  return 1;
}

