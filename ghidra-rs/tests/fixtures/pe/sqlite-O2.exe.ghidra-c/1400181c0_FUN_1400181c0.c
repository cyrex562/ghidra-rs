
uint FUN_1400181c0(longlong *param_1,undefined8 *param_2,int param_3,uint param_4,undefined8 param_5
                  ,longlong param_6,longlong param_7,longlong param_8)

{
  byte *pbVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  longlong local_78;
  undefined8 uStack_70;
  byte *local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  longlong *plStack_50;
  undefined8 local_48;
  
  local_58 = 0;
  local_68 = (byte *)0x0;
  uStack_60 = 0;
  local_78 = 0;
  uStack_70 = 0;
  local_48 = 0;
  plStack_50 = param_1;
  FUN_14000d980(&local_78,param_2,-1,'\x02',(undefined *)0x0);
  if (((uStack_70 & 2) != 0) && (uStack_70._2_1_ != '\x01')) {
    FUN_140033500(&local_78,'\x01');
  }
  pbVar1 = local_68;
  if (*(char *)((longlong)param_1 + 99) == '\0') {
    uVar2 = FUN_1400183a0(param_1,local_68,param_3,param_4,param_5,param_6,param_7,param_8,0,0,
                          (int *)0x0);
    if (pbVar1 != (byte *)0x0) {
      if (param_1[0x60] == 0) {
        if (pbVar1 < (byte *)param_1[0x3e]) {
          if ((byte *)param_1[0x3c] <= pbVar1) {
            *(longlong *)pbVar1 = param_1[0x3b];
            param_1[0x3b] = (longlong)pbVar1;
            goto LAB_14001834c;
          }
          if ((byte *)param_1[0x3d] <= pbVar1) {
            *(longlong *)pbVar1 = param_1[0x39];
            param_1[0x39] = (longlong)pbVar1;
            goto LAB_14001834c;
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(pbVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)();
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)pbVar1);
      }
    }
  }
  else {
    if (((uStack_70 & 0x2400) != 0) || ((int)local_58 != 0)) {
      FUN_140032b50(&local_78);
    }
    uVar2 = FUN_1400183a0(param_1,(byte *)0x0,param_3,param_4,param_5,param_6,param_7,param_8,0,0,
                          (int *)0x0);
  }
LAB_14001834c:
  if ((uVar2 != 0) || (uVar4 = 0, *(char *)((longlong)param_1 + 99) != '\0')) {
    uVar4 = FUN_1400303b0(param_1,uVar2);
  }
  return uVar4;
}

