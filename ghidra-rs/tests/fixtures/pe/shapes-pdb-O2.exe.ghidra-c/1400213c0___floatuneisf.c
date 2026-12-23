
float __cdecl __floatuneisf(uchar *param_1,ulong64 param_2)

{
  short sVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ushort uVar4;
  uint uVar5;
  ulong128 *puVar6;
  ulonglong uVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  longlong lVar11;
  bool bVar12;
  float fVar13;
  undefined8 local_38;
  undefined8 uStack_30;
  ulonglong local_28;
  ulonglong local_20;
  
  if (param_2 == 0) {
    uVar5 = 1;
  }
  else {
    uVar4 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar9 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 0x10;
    if (uVar9 < 0x10) {
      uVar5 = uVar9;
    }
  }
  uVar5 = -uVar5 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar5) - 1;
  uVar9 = uVar5 & 0xffff;
  uVar7 = (ulonglong)uVar9;
  uVar3 = (ulonglong)(uVar9 >> 2);
  switch(uVar3) {
  case 0:
    return 0.0;
  case 1:
    uVar3 = (ulonglong)*(uint *)param_1;
    break;
  case 2:
    uVar3 = *(ulonglong *)param_1;
    if ((longlong)uVar3 < 0) {
      return (float)uVar3;
    }
    break;
  case 3:
    local_20 = *(ulonglong *)(param_1 + 4) >> 0x20;
    local_28 = *(ulonglong *)(param_1 + 4) << 0x20 | (ulonglong)*(uint *)param_1;
    puVar6 = (ulong128 *)&local_28;
    goto LAB_1400214b5;
  case 4:
    local_38 = *(undefined8 *)param_1;
    uStack_30 = *(undefined8 *)(param_1 + 8);
    puVar6 = (ulong128 *)&local_38;
LAB_1400214b5:
    fVar13 = __floatuntisf(puVar6);
    return fVar13;
  default:
    if (uVar7 == 0) {
      lVar8 = 0;
    }
    else {
      lVar11 = -1;
      lVar8 = 0;
      do {
        uVar9 = *(uint *)(param_1 + lVar11 * 4 + uVar7);
        uVar10 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar10 == 0; uVar10 = uVar10 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar10 ^ 0x1f) + lVar8;
      } while ((uVar9 == 0) && (uVar2 = -lVar11, lVar11 = lVar11 + -1, uVar2 != uVar3));
    }
    uVar7 = uVar7 * 8 - lVar8;
    uVar3 = 0;
    if (0x19 < uVar7) {
      uVar3 = uVar7 - 0x1a;
    }
    uVar10 = (uint)uVar3;
    uVar9 = uVar10 >> 5;
    if (uVar9 != 0) {
      uVar7 = 0;
      do {
        if (*(int *)(param_1 + uVar7) != 0) {
          bVar12 = true;
          goto LAB_14002156c;
        }
        uVar7 = uVar7 + 4;
      } while (uVar9 * 4 != uVar7);
    }
    bVar12 = (*(uint *)(param_1 + (ulonglong)uVar9 * 4) & ~(-1 << ((byte)uVar3 & 0x1f))) != 0;
LAB_14002156c:
    if ((short)uVar5 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar5 = *(uint *)(param_1 + (uVar3 >> 3)) >> ((byte)uVar3 & 7);
    if ((~uVar10 & 7) == 0) {
      uVar5 = uVar5 + (uint)param_1[(uVar3 >> 3) + 4] * 0x2000000;
    }
    fVar13 = ldexp__func_86((float)((uint)bVar12 | uVar5 & 0x3ffffff),uVar10);
    return fVar13;
  }
  return (float)(longlong)uVar3;
}

