
ulong sqlite3AuthReadCol(long *param_1,undefined8 param_2,undefined8 param_3,ulong param_4)

{
  ulong uVar1;
  undefined8 uVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  long lVar5;
  
  lVar5 = *param_1;
  if (*(char *)(lVar5 + 0xc5) == '\0') {
    uVar4 = *(undefined8 *)
             (*(long *)(lVar5 + 0x20) +
             (-(param_4 >> 0x1f & 1) & 0xffffffe000000000 | (param_4 & 0xffffffff) << 5));
    uVar1 = (**(code **)(lVar5 + 0x1f0))
                      (*(undefined8 *)(lVar5 + 0x1f8),0x14,param_2,param_3,uVar4,param_1[0x2a]);
    if ((int)uVar1 == 1) {
      uVar2 = sqlite3_mprintf("%s.%s",param_2,param_3);
      if (((int)param_4 != 0) || (2 < *(int *)(lVar5 + 0x28))) {
        uVar2 = sqlite3_mprintf("%s.%z",uVar4,uVar2);
      }
      sqlite3ErrorMsg(param_1,"access to %z is prohibited",uVar2);
      uVar1 = 1;
      uVar3 = 0x17;
    }
    else {
      if ((uVar1 & 0xfffffffd) == 0) {
        return uVar1;
      }
      uVar1 = uVar1 & 0xffffffff;
      sqlite3ErrorMsg(param_1,"authorizer malfunction");
      uVar3 = 1;
    }
    *(undefined4 *)(param_1 + 3) = uVar3;
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}

