
ulonglong FUN_140031b50(ulonglong *param_1,ulonglong param_2)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  ushort uVar4;
  ulonglong *puVar5;
  longlong lVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  undefined4 in_XMM0_Db;
  undefined4 extraout_XMM0_Db;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  longlong local_20;
  
  if (param_2 == 0) {
    uVar9 = 1;
  }
  else {
    uVar4 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 0x10;
    if (uVar8 < 0x10) {
      uVar9 = uVar8;
    }
  }
  uVar9 = -uVar9 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar9) - 1 & 0xffff;
  uVar10 = (ulonglong)(uVar9 >> 2);
  switch(uVar10) {
  case 0:
    return 0;
  case 1:
    return CONCAT44(in_XMM0_Db,(float)(int)*param_1);
  case 2:
    return CONCAT44(in_XMM0_Db,(float)(longlong)*param_1);
  case 3:
    local_28 = *(longlong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1;
    local_20 = *(longlong *)((longlong)param_1 + 4) >> 0x20;
    puVar5 = &local_28;
    break;
  case 4:
    local_38 = *param_1;
    uStack_30 = param_1[1];
    puVar5 = &local_38;
    break;
  default:
    if ((ulonglong)uVar9 == 0) {
      lVar6 = 0;
    }
    else {
      uVar8 = *(int *)((longlong)param_1 + uVar10 * 4 + -4) >> 0x1f;
      lVar6 = 0;
      do {
        uVar10 = uVar10 - 1;
        uVar1 = *(uint *)((longlong)param_1 + uVar10 * 4);
        uVar7 = uVar1 ^ uVar8;
        uVar3 = 0x1f;
        if (uVar7 != 0) {
          for (; uVar7 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar6 = (ulonglong)(uVar3 ^ 0x1f) + lVar6;
      } while ((uVar1 == uVar8) && (uVar10 != 0));
    }
    uVar11 = ((ulonglong)uVar9 * 8 + 1) - lVar6;
    uVar10 = 0;
    if (0x1a < uVar11) {
      uVar10 = uVar11 - 0x1b;
    }
    if (uVar10 >> 5 != 0) {
      lVar6 = 0;
      do {
        if (*(int *)((longlong)param_1 + lVar6) != 0) break;
        lVar6 = lVar6 + 4;
      } while ((uVar10 >> 5) * 4 != lVar6);
    }
    uVar11 = uVar10 & 0xffffff07;
    if (5 < ((byte)uVar10 & 7)) {
      uVar11 = CONCAT71((int7)(uVar11 >> 8),'\x1b' - ((byte)uVar10 + 3 & 7));
    }
    uVar10 = FUN_140026b70(uVar11,(int)uVar10);
    return uVar10;
  }
  uVar9 = FUN_140031d50(puVar5);
  return CONCAT44(extraout_XMM0_Db,uVar9);
}

