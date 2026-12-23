
double __cdecl __floateidf(uchar *param_1,ulong64 param_2)

{
  longlong lVar1;
  short sVar2;
  uint uVar3;
  double dVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  ulong128 *puVar8;
  longlong lVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  bool bVar15;
  undefined8 local_38;
  undefined8 uStack_30;
  ulonglong local_28;
  longlong local_20;
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar11 < 0x10) {
      uVar7 = uVar11;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar7) - 1;
  uVar11 = uVar7 & 0xffff;
  uVar12 = (ulonglong)(uVar11 >> 2);
  switch(uVar12) {
  case 0:
    return 0.0;
  case 1:
    return (double)*(int *)param_1;
  case 2:
    return (double)*(longlong *)param_1;
  case 3:
    local_28 = *(longlong *)(param_1 + 4) << 0x20 | (ulonglong)*(uint *)param_1;
    local_20 = *(longlong *)(param_1 + 4) >> 0x20;
    puVar8 = (ulong128 *)&local_28;
    break;
  case 4:
    local_38 = *(undefined8 *)param_1;
    uStack_30 = *(undefined8 *)(param_1 + 8);
    puVar8 = (ulong128 *)&local_38;
    break;
  default:
    if ((ulonglong)uVar11 == 0) {
      lVar9 = 0;
    }
    else {
      lVar1 = uVar12 * 4;
      lVar9 = 0;
      do {
        uVar12 = uVar12 - 1;
        uVar10 = *(uint *)(param_1 + uVar12 * 4) ^ *(int *)(param_1 + lVar1 + -4) >> 0x1f;
        uVar3 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar9 = (ulonglong)(uVar3 ^ 0x1f) + lVar9;
      } while ((*(uint *)(param_1 + uVar12 * 4) == *(int *)(param_1 + lVar1 + -4) >> 0x1f) &&
              (uVar12 != 0));
    }
    uVar13 = ((ulonglong)uVar11 * 8 + 1) - lVar9;
    uVar12 = 0;
    if (0x37 < uVar13) {
      uVar12 = uVar13 - 0x38;
    }
    uVar13 = uVar12 >> 5;
    if (uVar13 != 0) {
      lVar9 = 0;
      do {
        if (*(int *)(param_1 + lVar9) != 0) {
          bVar15 = true;
          goto LAB_14002ee6b;
        }
        lVar9 = lVar9 + 4;
      } while (uVar13 * 4 != lVar9);
    }
    bVar15 = (*(uint *)(param_1 + uVar13 * 4) & ~(-1 << ((byte)uVar12 & 0x1f))) != 0;
LAB_14002ee6b:
    if ((short)uVar7 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar14 = uVar12 >> 3;
    bVar5 = (byte)uVar12 & 7;
    uVar13 = (ulonglong)
             (CONCAT25(*(undefined2 *)(param_1 + uVar14 + 5),
                       CONCAT14(param_1[uVar14 + 4],*(undefined4 *)(param_1 + uVar14))) >> bVar5);
    if ((uVar12 & 7) != 0) {
      uVar13 = uVar13 | (ulonglong)param_1[uVar14 + 7] << (0x38 - bVar5 & 0x3f);
    }
    dVar4 = ldexp__func_38((double)((longlong)((bVar15 | uVar13) << 8) >> 8),(int)uVar12);
    return dVar4;
  }
  dVar4 = __floattidf(puVar8);
  return dVar4;
}

