
ulong sqlite3AuthCheck(long *param_1)

{
  ulong uVar1;
  char *pcVar2;
  long lVar3;
  undefined4 uVar4;
  
  lVar3 = *param_1;
  if (((*(code **)(lVar3 + 0x1f0) == (code *)0x0) || (*(char *)(lVar3 + 0xc5) != '\0')) ||
     (*(char *)((long)param_1 + 0x10c) != '\0')) {
    uVar1 = 0;
  }
  else {
    uVar1 = (**(code **)(lVar3 + 0x1f0))(*(undefined8 *)(lVar3 + 0x1f8));
    if ((int)uVar1 == 1) {
      uVar4 = 0x17;
      pcVar2 = "not authorized";
    }
    else {
      if ((uVar1 & 0xfffffffd) == 0) {
        return uVar1;
      }
      uVar4 = 1;
      pcVar2 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar2);
    uVar1 = 1;
    *(undefined4 *)(param_1 + 3) = uVar4;
  }
  return uVar1;
}

