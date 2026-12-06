
ulonglong FUN_140021c10(ulonglong *param_1,ulonglong param_2)

{
  short sVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ushort uVar4;
  ulonglong *puVar5;
  ulonglong uVar6;
  longlong lVar7;
  uint uVar8;
  uint uVar9;
  longlong lVar10;
  int iVar11;
  undefined4 in_XMM0_Db;
  undefined4 extraout_XMM0_Db;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  ulonglong local_20;
  
  if (param_2 == 0) {
    uVar9 = 1;
  }
  else {
    uVar4 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 0x10;
    if (uVar8 < 0x10) {
      uVar9 = uVar8;
    }
  }
  uVar9 = -uVar9 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar9) - 1 & 0xffff;
  uVar6 = (ulonglong)uVar9;
  uVar3 = (ulonglong)(uVar9 >> 2);
  switch(uVar3) {
  case 0:
    return 0;
  case 1:
    uVar3 = (ulonglong)(uint)*param_1;
    break;
  case 2:
    uVar3 = *param_1;
    if ((longlong)uVar3 < 0) {
      return CONCAT44(in_XMM0_Db,(float)uVar3);
    }
    break;
  case 3:
    local_20 = *(ulonglong *)((longlong)param_1 + 4) >> 0x20;
    local_28 = *(ulonglong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1;
    puVar5 = &local_28;
    goto LAB_140021d05;
  case 4:
    local_38 = *param_1;
    uStack_30 = param_1[1];
    puVar5 = &local_38;
LAB_140021d05:
    iVar11 = FUN_140021e10(puVar5);
    return CONCAT44(extraout_XMM0_Db,iVar11);
  default:
    if (uVar6 == 0) {
      lVar7 = 0;
    }
    else {
      lVar10 = -1;
      lVar7 = 0;
      do {
        uVar9 = *(uint *)((longlong)param_1 + lVar10 * 4 + uVar6);
        uVar8 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar8 == 0; uVar8 = uVar8 - 1) {
          }
        }
        lVar7 = (ulonglong)(uVar8 ^ 0x1f) + lVar7;
      } while ((uVar9 == 0) && (uVar2 = -lVar10, lVar10 = lVar10 + -1, uVar2 != uVar3));
    }
    uVar6 = uVar6 * 8 - lVar7;
    uVar3 = 0;
    if (0x19 < uVar6) {
      uVar3 = uVar6 - 0x1a;
    }
    uVar9 = (uint)uVar3 >> 5;
    if (uVar9 != 0) {
      uVar6 = 0;
      do {
        if (*(int *)((longlong)param_1 + uVar6) != 0) break;
        uVar6 = uVar6 + 4;
      } while (uVar9 * 4 != uVar6);
    }
    uVar3 = FUN_140018270(uVar3 & 0xffffff07,(uint)uVar3);
    return uVar3;
  }
  return CONCAT44(in_XMM0_Db,(float)(longlong)uVar3);
}

