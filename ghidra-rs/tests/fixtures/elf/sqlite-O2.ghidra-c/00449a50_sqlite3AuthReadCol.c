
uint sqlite3AuthReadCol(long *param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  long lVar1;
  undefined8 uVar2;
  uint uVar3;
  undefined8 uVar4;
  
  uVar3 = 0;
  lVar1 = *param_1;
  if (*(char *)(lVar1 + 0xc5) == '\0') {
    uVar2 = *(undefined8 *)((long)param_4 * 0x20 + *(long *)(lVar1 + 0x20));
    uVar3 = (**(code **)(lVar1 + 0x1f0))
                      (*(undefined8 *)(lVar1 + 0x1f8),0x14,param_2,param_3,uVar2,param_1[0x2a]);
    if (uVar3 == 1) {
      uVar4 = sqlite3_mprintf("%s.%s",param_2,param_3);
      if ((2 < *(int *)(lVar1 + 0x28)) || (param_4 != 0)) {
        uVar4 = sqlite3_mprintf("%s.%z",uVar2,uVar4);
      }
      sqlite3ErrorMsg(param_1,"access to %z is prohibited",uVar4);
      *(undefined4 *)(param_1 + 3) = 0x17;
    }
    else if ((uVar3 & 0xfffffffd) != 0) {
      sqlite3ErrorMsg(param_1,"authorizer malfunction");
      *(undefined4 *)(param_1 + 3) = 1;
    }
  }
  return uVar3;
}

