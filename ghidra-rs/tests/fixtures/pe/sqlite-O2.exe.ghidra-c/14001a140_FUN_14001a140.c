
uint FUN_14001a140(longlong *param_1,undefined8 *param_2,byte param_3,undefined8 param_4,
                  undefined8 param_5)

{
  byte *pbVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  uint uVar5;
  longlong local_68;
  undefined8 uStack_60;
  byte *local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  longlong *plStack_40;
  undefined8 local_38;
  
  local_48 = 0;
  local_58 = (byte *)0x0;
  uStack_50 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_38 = 0;
  plStack_40 = param_1;
  FUN_14000d980(&local_68,param_2,-1,'\x02',(undefined *)0x0);
  if (((uStack_60 & 2) != 0) && (uStack_60._2_1_ != '\x01')) {
    FUN_140033500(&local_68,'\x01');
  }
  pbVar1 = local_58;
  if (*(char *)((longlong)param_1 + 99) == '\0') {
    if (local_58 != (byte *)0x0) {
      uVar4 = FUN_140019d70(param_1,local_58,param_3,param_4,param_5,0);
      uVar5 = (uint)uVar4;
      if (param_1[0x60] != 0) {
        FUN_14001cf80((longlong)param_1,(ulonglong)pbVar1);
        goto LAB_14001a20a;
      }
      if (pbVar1 < (byte *)param_1[0x3e]) {
        if ((byte *)param_1[0x3c] <= pbVar1) {
          *(longlong *)pbVar1 = param_1[0x3b];
          param_1[0x3b] = (longlong)pbVar1;
          goto LAB_14001a20a;
        }
        if ((byte *)param_1[0x3d] <= pbVar1) {
          *(longlong *)pbVar1 = param_1[0x39];
          param_1[0x39] = (longlong)pbVar1;
          goto LAB_14001a20a;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(pbVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pbVar1);
      goto LAB_14001a20a;
    }
  }
  else if (((uStack_60 & 0x2400) != 0) || ((int)local_48 != 0)) {
    FUN_140032b50(&local_68);
  }
  uVar5 = 0;
LAB_14001a20a:
  if ((uVar5 != 0) || (uVar2 = 0, *(char *)((longlong)param_1 + 99) != '\0')) {
    uVar2 = FUN_1400303b0(param_1,uVar5);
  }
  return uVar2;
}

