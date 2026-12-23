
ulonglong FUN_14004ca80(longlong param_1,int *param_2,byte *param_3,uint param_4,byte *param_5,
                       uint param_6)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  longlong *plVar4;
  byte *pbVar5;
  byte *pbVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  
  bVar1 = param_3[1];
  bVar2 = param_5[1];
  pbVar5 = param_3 + *param_3;
  pbVar6 = param_5 + *param_5;
  if (bVar1 == bVar2) {
    if (0xf9 < (byte)(bVar1 - 7)) {
      uVar9 = 0;
      do {
        uVar8 = (uint)pbVar5[uVar9] - (uint)pbVar6[uVar9];
        if (uVar8 != 0) {
          if ((char)(*pbVar6 ^ *pbVar5) < '\0') {
            uVar8 = (uint)(-1 < (char)*pbVar5) * 2 - 1;
          }
          goto LAB_14004cbd8;
        }
        uVar9 = uVar9 + 1;
      } while ((byte)((&DAT_1400ff680)[bVar1] + ((&DAT_1400ff680)[bVar1] == '\0')) != uVar9);
    }
    lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x10) + 0x28);
    uVar9 = 0;
    if (1 < *(ushort *)(lVar3 + 6)) {
      plVar4 = *(longlong **)(param_1 + 0x18);
      if (*param_2 == 0) {
        FUN_1400417b0(lVar3,param_6,param_5,(longlong)plVar4);
        *param_2 = 1;
      }
      uVar9 = FUN_140042eb0(param_4,param_3,plVar4,1);
      return uVar9;
    }
  }
  else {
    uVar8 = (uint)bVar1 - (uint)bVar2;
    if (bVar1 < 8 || bVar2 < 8) {
      if (7 < bVar1) {
        uVar8 = 0xffffffff;
      }
      uVar7 = uVar8;
      if (7 < bVar2) {
        uVar7 = 1;
      }
      if ((int)uVar7 < 1) {
        if ((char)*pbVar6 < '\0') {
          uVar8 = 1;
        }
      }
      else {
        uVar8 = 0xffffffff;
        if (-1 < (char)*pbVar5) {
          uVar8 = uVar7;
        }
      }
    }
LAB_14004cbd8:
    uVar9 = (ulonglong)-uVar8;
    if (**(char **)(*(longlong *)(*(longlong *)(param_1 + 0x10) + 0x28) + 0x18) == '\0') {
      uVar9 = (ulonglong)uVar8;
    }
  }
  return uVar9;
}

