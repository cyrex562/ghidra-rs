
undefined1 __cdecl __fixunshfei(uchar *param_1,uint param_2,float2 param_3)

{
  uchar *puVar1;
  short sVar2;
  ushort uVar3;
  float2 fVar4;
  char cVar6;
  byte bVar5;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  float fVar10;
  float fVar11;
  undefined4 local_58;
  uint uStack_54;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar9 = 1;
  }
  else {
    uVar3 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar5 = 0x1f;
    if (uVar3 != 0) {
      bVar5 = (byte)sVar2;
    }
    uVar8 = 1 << (0x10 - (bVar5 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar8 < 8) {
      uVar9 = uVar8;
    }
  }
  uVar9 = -uVar9 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   - 1) + uVar9 & 0xffff;
  uStack_54 = uVar9 >> 2;
  switch(uVar9 >> 2) {
  case 0:
    break;
  case 1:
    fVar11 = __extendhfsf2(param_3);
    uStack_54 = (uint)fVar11;
    *(uint *)param_1 = (int)(fVar11 - 2.1474836e+09) & (int)uStack_54 >> 0x1f | uStack_54;
    break;
  case 2:
    fVar10 = __extendhfsf2(param_3);
    fVar11 = 9.223372e+18;
    if (9.223372e+18 > fVar10) {
      fVar11 = 0.0;
    }
    uStack_54 = (uint)((ulonglong)(longlong)ROUND(fVar10 - fVar11) >> 0x20);
    uStack_54 = (uint)(9.223372e+18 <= fVar10) << 0x1f ^ uStack_54;
    local_58 = (undefined4)(longlong)ROUND(fVar10 - fVar11);
    *(uint *)(param_1 + 4) = uStack_54;
    *(undefined4 *)param_1 = local_58;
    break;
  case 3:
    __fixunshfti((ulong128 *)&local_30,param_3);
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    uStack_54 = local_28;
    break;
  case 4:
    __fixunshfti((ulong128 *)&local_40,param_3);
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    uStack_54 = local_34;
    break;
  default:
    bVar5 = 0;
    fVar4 = param_3;
    if (((byte)((ushort)param_3 >> 10) - 1 & 0x1f) < 0x1e) {
      uVar3 = (ushort)param_3 >> 10 & 0x1f;
      cVar6 = '\x19';
      if (0x19 < uVar3) {
        cVar6 = (char)uVar3;
      }
      bVar5 = cVar6 - 0x19;
      if (0x19 < uVar3) {
        fVar4 = (float2)((ushort)param_3 & 0x83ff | 0x3800);
        if (((ushort)param_3 & 0x3ff | 0x3800) < 0x7c00) {
          fVar4 = (float2)((ushort)param_3 & 0x83ff | 0x6400);
        }
      }
    }
    fVar11 = __extendhfsf2(fVar4);
    if (uVar9 == 0) {
      param_1 = (byte *)0x1;
    }
    else {
      uVar8 = 0;
      do {
        puVar1 = param_1 + uVar8;
        puVar1[0] = '\0';
        puVar1[1] = '\0';
        puVar1[2] = '\0';
        puVar1[3] = '\0';
        uVar8 = uVar8 + 4;
      } while (uVar9 != uVar8);
    }
    uStack_54 = ((int)fVar11 & 0xffffU) << (bVar5 & 0x1f) |
                (uint)(~(-1 << (bVar5 & 0x1f)) & *param_1);
    if ((bVar5 & 7) < 6) {
      if ((bVar5 & 7) != 5) {
        uStack_54 = uStack_54 | (uint)(-2 << (bVar5 + 2 & 7) & param_1[1]) << 8;
      }
    }
    else {
      bVar7 = bVar5 + 3 & 7;
      uVar3 = CONCAT11(param_1[2] >> bVar7,bVar5 + 3) & 0xff07;
      param_1[2] = (byte)(((int)fVar11 & 0xffffU) >> (0xb - bVar7 & 0x1f)) |
                   (char)(uVar3 >> 8) << (sbyte)uVar3;
    }
    *(short *)param_1 = (short)uStack_54;
  }
  return (char)uStack_54;
}

