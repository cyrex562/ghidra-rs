
float2 __cdecl __floateihf(uchar *param_1,ulong64 param_2)

{
  longlong lVar1;
  short sVar2;
  uint uVar3;
  float2 fVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  ulong128 *puVar8;
  longlong lVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  float fVar15;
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
  uVar13 = (ulonglong)(uVar11 >> 2);
  switch(uVar13) {
  case 0:
    return SUB82(param_1,0);
  case 1:
    fVar15 = (float)*(int *)param_1;
    goto LAB_140022ecd;
  case 2:
    fVar15 = (float)*(longlong *)param_1;
    goto LAB_140022ecd;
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
      lVar1 = uVar13 * 4;
      lVar9 = 0;
      do {
        uVar13 = uVar13 - 1;
        uVar10 = *(uint *)(param_1 + uVar13 * 4) ^ *(int *)(param_1 + lVar1 + -4) >> 0x1f;
        uVar3 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar9 = (ulonglong)(uVar3 ^ 0x1f) + lVar9;
      } while ((*(uint *)(param_1 + uVar13 * 4) == *(int *)(param_1 + lVar1 + -4) >> 0x1f) &&
              (uVar13 != 0));
    }
    uVar12 = ((ulonglong)uVar11 * 8 + 1) - lVar9;
    uVar13 = 0;
    if (0xd < uVar12) {
      uVar13 = uVar12 - 0xe;
    }
    uVar12 = uVar13 >> 5;
    if (uVar12 != 0) {
      lVar9 = 0;
      do {
        if (*(int *)(param_1 + lVar9) != 0) {
          bVar14 = true;
          goto LAB_140022f7b;
        }
        lVar9 = lVar9 + 4;
      } while (uVar12 * 4 != lVar9);
    }
    bVar14 = (*(uint *)(param_1 + uVar12 * 4) & ~(-1 << ((byte)uVar13 & 0x1f))) != 0;
LAB_140022f7b:
    if ((short)uVar7 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar12 = uVar13 & 0xffffff07;
    fVar4 = (float2)uVar12;
    uVar7 = (uint)(*(ushort *)(param_1 + (uVar13 >> 3)) >> (byte)uVar12);
    if (2 < (byte)uVar12) {
      bVar5 = 0xe - ((byte)uVar13 + 6 & 7);
      fVar4 = (float2)CONCAT71((int7)(uVar12 >> 8),bVar5);
      uVar7 = (uint)param_1[(uVar13 >> 3) + 2] << (bVar5 & 0x1f) | uVar7;
    }
    __truncsfhf2((float)((int)(short)((uVar7 | bVar14) << 2) >> 2));
    fVar4 = ldexp__func_90(fVar4,(int)uVar13);
    return fVar4;
  }
  fVar15 = __floattisf(puVar8);
LAB_140022ecd:
  fVar4 = __truncsfhf2(fVar15);
  return fVar4;
}

