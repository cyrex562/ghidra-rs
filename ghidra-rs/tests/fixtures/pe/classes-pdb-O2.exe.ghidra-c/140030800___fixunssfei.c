
byte __cdecl __fixunssfei(uchar *param_1,ulong64 param_2,float param_3)

{
  short sVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  uint *puVar5;
  ulonglong uVar6;
  uchar *puVar7;
  uint uVar8;
  float fVar9;
  int iVar10;
  ulonglong uVar11;
  uchar extraout_XMM0_Ba;
  uchar extraout_XMM0_Ba_00;
  uchar extraout_XMM0_Bb;
  uchar extraout_XMM0_Bb_00;
  uchar extraout_XMM0_Bc;
  uchar extraout_XMM0_Bc_00;
  uchar extraout_XMM0_Bd;
  uchar extraout_XMM0_Bd_00;
  uchar extraout_XMM0_Be;
  uchar extraout_XMM0_Be_00;
  uchar extraout_XMM0_Bf;
  uchar extraout_XMM0_Bf_00;
  uchar extraout_XMM0_Bg;
  uchar extraout_XMM0_Bg_00;
  uchar extraout_XMM0_Bh;
  uchar extraout_XMM0_Bh_00;
  uchar extraout_XMM0_Bi;
  uchar extraout_XMM0_Bi_00;
  uchar extraout_XMM0_Bj;
  uchar extraout_XMM0_Bj_00;
  uchar extraout_XMM0_Bk;
  uchar extraout_XMM0_Bk_00;
  uchar extraout_XMM0_Bl;
  uchar extraout_XMM0_Bl_00;
  uchar extraout_XMM0_Bm;
  uchar extraout_XMM0_Bn;
  uchar extraout_XMM0_Bo;
  uchar extraout_XMM0_Bp;
  float in_XMM1_Da;
  
  if (param_2 == 0) {
    uVar4 = 1;
  }
  else {
    uVar3 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 0x10;
    if (uVar8 < 0x10) {
      uVar4 = uVar8;
    }
  }
  uVar4 = -uVar4 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar4) - 1 & 0xffff;
  uVar6 = (ulonglong)uVar4;
  uVar4 = uVar4 >> 2;
  if (uVar4 < 5) {
    puVar5 = &switchD_140030890::switchdataD_1400602cc;
    switch(uVar4) {
    case 1:
      puVar5 = (uint *)(longlong)param_3;
      *(int *)param_1 = (int)puVar5;
      break;
    case 2:
      uVar6 = (ulonglong)param_3;
      *(ulonglong *)param_1 = (longlong)(param_3 - 9.223372e+18) & (longlong)uVar6 >> 0x3f | uVar6;
      return (char)uVar6;
    case 3:
      __fixunssfti((ulong128 *)
                   ((longlong)&switchD_140030890::switchdataD_1400602cc +
                   (longlong)(int)(&switchD_140030890::switchdataD_1400602cc)[uVar4]),in_XMM1_Da);
      *param_1 = extraout_XMM0_Ba_00;
      param_1[1] = extraout_XMM0_Bb_00;
      param_1[2] = extraout_XMM0_Bc_00;
      param_1[3] = extraout_XMM0_Bd_00;
      param_1[4] = extraout_XMM0_Be_00;
      param_1[5] = extraout_XMM0_Bf_00;
      param_1[6] = extraout_XMM0_Bg_00;
      param_1[7] = extraout_XMM0_Bh_00;
      param_1[8] = extraout_XMM0_Bi_00;
      param_1[9] = extraout_XMM0_Bj_00;
      param_1[10] = extraout_XMM0_Bk_00;
      param_1[0xb] = extraout_XMM0_Bl_00;
      return extraout_XMM0_Bi_00;
    case 4:
      __fixunssfti((ulong128 *)
                   ((longlong)&switchD_140030890::switchdataD_1400602cc +
                   (longlong)(int)(&switchD_140030890::switchdataD_1400602cc)[uVar4]),in_XMM1_Da);
      *param_1 = extraout_XMM0_Ba;
      param_1[1] = extraout_XMM0_Bb;
      param_1[2] = extraout_XMM0_Bc;
      param_1[3] = extraout_XMM0_Bd;
      param_1[4] = extraout_XMM0_Be;
      param_1[5] = extraout_XMM0_Bf;
      param_1[6] = extraout_XMM0_Bg;
      param_1[7] = extraout_XMM0_Bh;
      param_1[8] = extraout_XMM0_Bi;
      param_1[9] = extraout_XMM0_Bj;
      param_1[10] = extraout_XMM0_Bk;
      param_1[0xb] = extraout_XMM0_Bl;
      param_1[0xc] = extraout_XMM0_Bm;
      param_1[0xd] = extraout_XMM0_Bn;
      param_1[0xe] = extraout_XMM0_Bo;
      param_1[0xf] = extraout_XMM0_Bp;
      return extraout_XMM0_Bm;
    }
    return (char)puVar5;
  }
  uVar4 = 0;
  fVar9 = param_3;
  if ((byte)((char)((uint)param_3 >> 0x17) - 1U) < 0xfe) {
    uVar8 = (uint)param_3 >> 0x17 & 0xff;
    uVar4 = 0x96;
    if (0x96 < uVar8) {
      uVar4 = uVar8;
    }
    uVar4 = uVar4 + 0x7fffff6a & 0x7fffffff;
    if (0x96 < uVar8) {
      fVar9 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
      if (((uint)param_3 & 0x7fffff | 0x3f000000) < 0x7f800000) {
        fVar9 = (float)((uint)param_3 & 0x807fffff | 0x4b000000);
      }
    }
  }
  if (uVar6 == 0) {
    param_1 = (uchar *)0x1;
  }
  else {
    uVar8 = (uint)(uVar6 - 4);
    puVar7 = param_1;
    if ((~uVar8 & 0x1c) != 0) {
      uVar11 = (ulonglong)(((uint)(uVar6 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar7[0] = '\0';
        puVar7[1] = '\0';
        puVar7[2] = '\0';
        puVar7[3] = '\0';
        puVar7 = puVar7 + 4;
        uVar11 = uVar11 - 1;
      } while (uVar11 != 0);
    }
    if (0x1b < uVar8) {
      do {
        puVar7[0] = '\0';
        puVar7[1] = '\0';
        puVar7[2] = '\0';
        puVar7[3] = '\0';
        puVar7[4] = '\0';
        puVar7[5] = '\0';
        puVar7[6] = '\0';
        puVar7[7] = '\0';
        puVar7[8] = '\0';
        puVar7[9] = '\0';
        puVar7[10] = '\0';
        puVar7[0xb] = '\0';
        puVar7[0xc] = '\0';
        puVar7[0xd] = '\0';
        puVar7[0xe] = '\0';
        puVar7[0xf] = '\0';
        puVar7[0x10] = '\0';
        puVar7[0x11] = '\0';
        puVar7[0x12] = '\0';
        puVar7[0x13] = '\0';
        puVar7[0x14] = '\0';
        puVar7[0x15] = '\0';
        puVar7[0x16] = '\0';
        puVar7[0x17] = '\0';
        puVar7[0x18] = '\0';
        puVar7[0x19] = '\0';
        puVar7[0x1a] = '\0';
        puVar7[0x1b] = '\0';
        puVar7[0x1c] = '\0';
        puVar7[0x1d] = '\0';
        puVar7[0x1e] = '\0';
        puVar7[0x1f] = '\0';
        puVar7 = puVar7 + 0x20;
      } while (puVar7 != param_1 + uVar6);
    }
  }
  uVar6 = (ulonglong)(uVar4 >> 3);
  bVar2 = (byte)uVar4 & 7;
  if ((uVar4 & 7) != 0) {
    param_1[uVar6 + 3] =
         (byte)((uint)(int)fVar9 >> (0x18 - bVar2 & 0x1f)) | param_1[uVar6 + 3] & -1 << bVar2;
  }
  iVar10 = (int)fVar9 << bVar2;
  bVar2 = (byte)iVar10 | param_1[uVar6] & ~(-1 << bVar2);
  param_1[uVar6] = bVar2;
  *(short *)(param_1 + uVar6 + 1) = (short)((uint)iVar10 >> 8);
  return bVar2;
}

