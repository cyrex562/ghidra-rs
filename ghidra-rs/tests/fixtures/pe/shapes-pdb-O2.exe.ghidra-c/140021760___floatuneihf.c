
float2 __cdecl __floatuneihf(uchar *param_1,ulong64 param_2)

{
  short sVar1;
  uint uVar2;
  ulonglong uVar3;
  float2 fVar4;
  ulonglong uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  ulong128 *puVar9;
  ulonglong uVar10;
  uint uVar11;
  longlong lVar12;
  char cVar13;
  longlong lVar14;
  bool bVar15;
  float fVar16;
  undefined8 local_38;
  undefined8 uStack_30;
  ulonglong local_28;
  ulonglong local_20;
  
  if (param_2 == 0) {
    uVar8 = 1;
  }
  else {
    uVar7 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 0x10;
    if (uVar11 < 0x10) {
      uVar8 = uVar11;
    }
  }
  uVar8 = -uVar8 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar8) - 1;
  uVar11 = uVar8 & 0xffff;
  uVar10 = (ulonglong)uVar11;
  uVar5 = (ulonglong)(uVar11 >> 2);
  switch(uVar5) {
  case 0:
    return SUB82(param_1,0);
  case 1:
    uVar5 = (ulonglong)*(uint *)param_1;
    break;
  case 2:
    uVar5 = *(ulonglong *)param_1;
    if ((longlong)uVar5 < 0) {
      fVar16 = (float)uVar5;
      goto LAB_14002185c;
    }
    break;
  case 3:
    local_20 = *(ulonglong *)(param_1 + 4) >> 0x20;
    local_28 = *(ulonglong *)(param_1 + 4) << 0x20 | (ulonglong)*(uint *)param_1;
    puVar9 = (ulong128 *)&local_28;
    goto LAB_14002184e;
  case 4:
    local_38 = *(undefined8 *)param_1;
    uStack_30 = *(undefined8 *)(param_1 + 8);
    puVar9 = (ulong128 *)&local_38;
LAB_14002184e:
    fVar16 = __floatuntisf(puVar9);
    goto LAB_14002185c;
  default:
    if (uVar10 == 0) {
      lVar12 = 0;
    }
    else {
      lVar14 = -1;
      lVar12 = 0;
      do {
        uVar11 = *(uint *)(param_1 + lVar14 * 4 + uVar10);
        uVar2 = 0x1f;
        if (uVar11 != 0) {
          for (; uVar11 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        lVar12 = (ulonglong)(uVar2 ^ 0x1f) + lVar12;
      } while ((uVar11 == 0) && (uVar3 = -lVar14, lVar14 = lVar14 + -1, uVar3 != uVar5));
    }
    uVar10 = uVar10 * 8 - lVar12;
    uVar5 = 0;
    if (0xc < uVar10) {
      uVar5 = uVar10 - 0xd;
    }
    uVar11 = (uint)uVar5 >> 5;
    if (uVar11 != 0) {
      uVar10 = 0;
      do {
        if (*(int *)(param_1 + uVar10) != 0) {
          bVar15 = true;
          goto LAB_14002190b;
        }
        uVar10 = uVar10 + 4;
      } while (uVar11 * 4 != uVar10);
    }
    bVar15 = (*(uint *)(param_1 + (ulonglong)uVar11 * 4) & ~(-1 << ((byte)uVar5 & 0x1f))) != 0;
LAB_14002190b:
    if ((short)uVar8 == 0) {
      param_1 = (uchar *)0x1;
    }
    cVar13 = (char)((byte)uVar5 << 5) >> 5;
    uVar10 = uVar5 & 0xffffff07;
    fVar4 = (float2)uVar10;
    uVar8 = (uint)(*(ushort *)(param_1 + (uVar5 >> 3)) >> (sbyte)uVar10);
    if (cVar13 < '\0') {
      bVar6 = 0xd - (cVar13 + 5U & 7);
      fVar4 = (float2)CONCAT71((int7)(uVar10 >> 8),bVar6);
      uVar8 = (uint)param_1[(uVar5 >> 3) + 2] << (bVar6 & 0x1f) | uVar8;
    }
    __truncsfhf2((float)(uVar8 & 0x1fff | (uint)bVar15));
    fVar4 = ldexp__func_90(fVar4,(uint)uVar5);
    return fVar4;
  }
  fVar16 = (float)(longlong)uVar5;
LAB_14002185c:
  fVar4 = __truncsfhf2(fVar16);
  return fVar4;
}

