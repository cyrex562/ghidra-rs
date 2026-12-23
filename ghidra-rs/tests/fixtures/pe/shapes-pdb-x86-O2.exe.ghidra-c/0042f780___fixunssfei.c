
undefined1 __cdecl __fixunssfei(uchar *param_1,uint param_2,float param_3)

{
  uchar *puVar1;
  short sVar2;
  sbyte sVar3;
  byte bVar4;
  ushort uVar5;
  float fVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  undefined4 local_48;
  uint uStack_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar5 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar5 != 0) {
      bVar4 = (byte)sVar2;
    }
    uVar9 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 8;
    if (uVar9 < 8) {
      uVar7 = uVar9;
    }
  }
  uStack_44 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) -
                                (ushort)((param_2 & 7) == 0)) - 1) + uVar7 & 0xffff;
  switch(uStack_44 >> 2) {
  case 0:
    break;
  case 1:
    uStack_44 = (uint)param_3;
    *(uint *)param_1 = (int)(param_3 - 2.1474836e+09) & (int)uStack_44 >> 0x1f | uStack_44;
    break;
  case 2:
    fVar6 = 9.223372e+18;
    if (9.223372e+18 > param_3) {
      fVar6 = 0.0;
    }
    uStack_44 = (uint)((ulonglong)(longlong)ROUND(param_3 - fVar6) >> 0x20);
    uStack_44 = (uint)(9.223372e+18 <= param_3) << 0x1f ^ uStack_44;
    local_48 = (undefined4)(longlong)ROUND(param_3 - fVar6);
    *(uint *)(param_1 + 4) = uStack_44;
    *(undefined4 *)param_1 = local_48;
    break;
  case 3:
    __fixunssfti((ulong128 *)&local_30,param_3);
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    uStack_44 = local_28;
    break;
  case 4:
    __fixunssfti((ulong128 *)&local_40,param_3);
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    uStack_44 = local_34;
    break;
  default:
    uVar7 = 0;
    fVar6 = param_3;
    if ((byte)((char)((uint)param_3 >> 0x17) - 1U) < 0xfe) {
      uVar9 = (uint)param_3 >> 0x17 & 0xff;
      uVar7 = 0x96;
      if (0x96 < uVar9) {
        uVar7 = uVar9;
      }
      uVar7 = uVar7 + 0x7fffff6a & 0x7fffffff;
      if (0x96 < uVar9) {
        fVar6 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
        if (((uint)param_3 & 0x7fffff | 0x3f000000) < 0x7f800000) {
          fVar6 = (float)((uint)param_3 & 0x807fffff | 0x4b000000);
        }
      }
    }
    if (uStack_44 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar9 = 0;
      do {
        puVar1 = param_1 + uVar9;
        puVar1[0] = '\0';
        puVar1[1] = '\0';
        puVar1[2] = '\0';
        puVar1[3] = '\0';
        uVar9 = uVar9 + 4;
      } while (uStack_44 != uVar9);
    }
    uVar10 = uVar7 >> 3;
    uVar9 = CONCAT31(0xff,(char)uVar7) & 0xffffff07;
    sVar3 = (sbyte)uVar9;
    bVar4 = (char)(uVar9 >> 8) << sVar3;
    if ((uVar7 & 7) != 0) {
      param_1[uVar10 + 3] =
           (byte)((uint)(int)fVar6 >> (0x18U - sVar3 & 0x1f)) | param_1[uVar10 + 3] & bVar4;
    }
    iVar8 = (int)fVar6 << sVar3;
    bVar4 = (byte)iVar8 | param_1[uVar10] & ~bVar4;
    param_1[uVar10] = bVar4;
    *(short *)(param_1 + uVar10 + 1) = (short)((uint)iVar8 >> 8);
    uStack_44 = (uint)bVar4;
  }
  return (char)uStack_44;
}

