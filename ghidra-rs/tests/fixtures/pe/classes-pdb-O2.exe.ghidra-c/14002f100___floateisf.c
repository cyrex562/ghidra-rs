
float __cdecl __floateisf(uchar *param_1,ulong64 param_2)

{
  longlong lVar1;
  short sVar2;
  uint uVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  ulong128 *puVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  bool bVar13;
  float fVar14;
  undefined8 local_38;
  undefined8 uStack_30;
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
    uVar10 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar10 < 0x10) {
      uVar6 = uVar10;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar6) - 1;
  uVar10 = uVar6 & 0xffff;
  uVar11 = (ulonglong)(uVar10 >> 2);
  switch(uVar11) {
  case 0:
    return 0.0;
  case 1:
    return (float)*(int *)param_1;
  case 2:
    return (float)*(longlong *)param_1;
  case 3:
    local_28 = *(longlong *)(param_1 + 4) << 0x20 | (ulonglong)*(uint *)param_1;
    local_20 = *(longlong *)(param_1 + 4) >> 0x20;
    puVar7 = (ulong128 *)&local_28;
    break;
  case 4:
    local_38 = *(undefined8 *)param_1;
    uStack_30 = *(undefined8 *)(param_1 + 8);
    puVar7 = (ulong128 *)&local_38;
    break;
  default:
    if ((ulonglong)uVar10 == 0) {
      lVar8 = 0;
    }
    else {
      lVar1 = uVar11 * 4;
      lVar8 = 0;
      do {
        uVar11 = uVar11 - 1;
        uVar9 = *(uint *)(param_1 + uVar11 * 4) ^ *(int *)(param_1 + lVar1 + -4) >> 0x1f;
        uVar3 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar3 ^ 0x1f) + lVar8;
      } while ((*(uint *)(param_1 + uVar11 * 4) == *(int *)(param_1 + lVar1 + -4) >> 0x1f) &&
              (uVar11 != 0));
    }
    uVar12 = ((ulonglong)uVar10 * 8 + 1) - lVar8;
    uVar11 = 0;
    if (0x1a < uVar12) {
      uVar11 = uVar12 - 0x1b;
    }
    uVar12 = uVar11 >> 5;
    bVar4 = (byte)uVar11;
    if (uVar12 != 0) {
      lVar8 = 0;
      do {
        if (*(int *)(param_1 + lVar8) != 0) {
          bVar13 = true;
          goto LAB_14002f29b;
        }
        lVar8 = lVar8 + 4;
      } while (uVar12 * 4 != lVar8);
    }
    bVar13 = (*(uint *)(param_1 + uVar12 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_14002f29b:
    if ((short)uVar6 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar6 = *(uint *)(param_1 + (uVar11 >> 3)) >> (bVar4 & 7);
    if (5 < (bVar4 & 7)) {
      uVar6 = uVar6 | (uint)param_1[(uVar11 >> 3) + 4] << (0x1b - (bVar4 + 3 & 7) & 0x1f);
    }
    fVar14 = ldexp__func_86((float)((int)((bVar13 | uVar6) << 5) >> 5),(int)uVar11);
    return fVar14;
  }
  fVar14 = __floattisf(puVar7);
  return fVar14;
}

