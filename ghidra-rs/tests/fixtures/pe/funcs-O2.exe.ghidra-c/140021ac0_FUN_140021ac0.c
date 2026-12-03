
double FUN_140021ac0(ulonglong *param_1,ulonglong param_2)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  double dVar4;
  ushort uVar5;
  uint uVar6;
  ulonglong *puVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  longlong local_20;
  
  if (param_2 == 0) {
    uVar6 = 1;
  }
  else {
    uVar5 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar11 < 0x10) {
      uVar6 = uVar11;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar6) - 1;
  uVar11 = uVar6 & 0xffff;
  uVar12 = (ulonglong)(uVar11 >> 2);
  switch(uVar12) {
  case 0:
    return 0.0;
  case 1:
    return (double)(int)*param_1;
  case 2:
    return (double)(longlong)*param_1;
  case 3:
    local_28 = *(longlong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1;
    local_20 = *(longlong *)((longlong)param_1 + 4) >> 0x20;
    puVar7 = &local_28;
    break;
  case 4:
    local_38 = *param_1;
    uStack_30 = param_1[1];
    puVar7 = &local_38;
    break;
  default:
    if ((ulonglong)uVar11 == 0) {
      lVar8 = 0;
    }
    else {
      uVar9 = *(int *)((longlong)param_1 + uVar12 * 4 + -4) >> 0x1f;
      lVar8 = 0;
      do {
        uVar12 = uVar12 - 1;
        uVar1 = *(uint *)((longlong)param_1 + uVar12 * 4);
        uVar10 = uVar1 ^ uVar9;
        uVar3 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar3 ^ 0x1f) + lVar8;
      } while ((uVar1 == uVar9) && (uVar12 != 0));
    }
    uVar13 = ((ulonglong)uVar11 * 8 + 1) - lVar8;
    uVar12 = 0;
    if (0x37 < uVar13) {
      uVar12 = uVar13 - 0x38;
    }
    if (uVar12 >> 5 != 0) {
      lVar8 = 0;
      do {
        if (*(int *)((longlong)param_1 + lVar8) != 0) break;
        lVar8 = lVar8 + 4;
      } while ((uVar12 >> 5) * 4 != lVar8);
    }
    if ((short)uVar6 == 0) {
      param_1 = (ulonglong *)0x0;
    }
    uVar13 = uVar12 & 0xffffff07;
    if ((uVar12 & 7) != 0) {
      uVar13 = CONCAT71((int7)((ulonglong)param_1 >> 8),'8' - (char)uVar13) & 0xffffffff;
    }
    dVar4 = FUN_140009b50(uVar13,uVar12);
    return dVar4;
  }
  dVar4 = (double)FUN_140021ce0(puVar7);
  return dVar4;
}

