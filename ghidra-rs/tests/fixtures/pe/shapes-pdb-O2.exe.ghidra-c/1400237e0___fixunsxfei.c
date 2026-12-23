
undefined1 __cdecl __fixunsxfei(uchar *param_1,ulong64 param_2,float10 *param_3)

{
  short sVar1;
  ushort uVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  undefined1 (*pauVar8) [16];
  byte bVar9;
  ulonglong uVar10;
  float10 fVar11;
  float10 fVar12;
  undefined4 extraout_XMM0_Da;
  undefined8 extraout_XMM0_Qa;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  float10 local_98;
  float10 local_88 [2];
  undefined4 local_68;
  ulonglong local_58;
  ushort uStack_50;
  
  local_98 = *param_3;
  if (param_2 == 0) {
    uVar5 = 1;
  }
  else {
    uVar2 = (short)(((uint)param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar7 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 0x10;
    if (uVar7 < 0x10) {
      uVar5 = uVar7;
    }
  }
  uVar7 = (uint)param_2 & 7;
  uVar5 = -uVar5 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((short)uVar7 == 0)) +
                   uVar5) - 1 & 0xffff;
  uVar6 = (ulonglong)uVar5;
  uVar5 = uVar5 >> 2;
  if (uVar5 < 5) {
    uVar3 = (longlong)&switchD_140023879::switchdataD_140033524 +
            (longlong)(int)(&switchD_140023879::switchdataD_140033524)[uVar5];
    switch(uVar5) {
    case 1:
      local_68 = (undefined4)(longlong)ROUND(local_98);
      uVar3 = (longlong)ROUND(local_98) & 0xffffffff;
      *(undefined4 *)param_1 = local_68;
      break;
    case 2:
      fVar11 = (float10)9.223372e+18;
      fVar12 = (float10)0;
      if (fVar11 <= local_98) {
        fVar12 = fVar11;
      }
      uVar3 = (ulonglong)(fVar11 <= local_98) << 0x3f ^ (longlong)ROUND(local_98 - fVar12);
      *(ulonglong *)param_1 = uVar3;
      break;
    case 3:
      local_88[0] = local_98;
      __fixunsxfti((ulong128 *)local_88,(float10 *)(ulonglong)uVar7);
      uVar3 = (ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __fixunsxfti((ulong128 *)&local_98,(float10 *)(ulonglong)uVar7);
      uVar3 = extraout_XMM0_Qb >> 0x20;
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
  }
  else {
    uStack_50 = (ushort)((unkuint10)local_98 >> 0x40);
    uVar5 = 0;
    if ((uStack_50 - 1 & 0x7fff) < 0x7ffe) {
      uVar7 = uStack_50 & 0x7fff;
      uVar5 = 0x403e;
      if (0x403e < uVar7) {
        uVar5 = uVar7;
      }
      uVar5 = uVar5 + 0x7fffbfc2 & 0x7fffffff;
      if (0x403e < uVar7) {
        local_58 = SUB108(local_98,0);
        uVar2 = uStack_50 & 0x8000 | 0x3ffe;
        local_98 = (float10)CONCAT28(uVar2,local_58);
        if ((!NAN(local_98)) &&
           (uVar3 = (ulonglong)(uVar2 & 0x7fff),
           uVar3 < 0x8000 && (ulonglong)(0x7fffffffffffffff < local_58) <= 0x7fff - uVar3)) {
          local_98 = (float10)CONCAT28(uStack_50 & 0x8000 | 0x403e,local_58);
        }
      }
    }
    fVar11 = (float10)9.223372e+18;
    fVar12 = (float10)0;
    if (fVar11 <= local_98) {
      fVar12 = fVar11;
    }
    uVar3 = (ulonglong)(fVar11 <= local_98) << 0x3f ^ (longlong)ROUND(local_98 - fVar12);
    if (uVar6 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar7 = (uint)(uVar6 - 4);
      pauVar8 = (undefined1 (*) [16])param_1;
      if ((~uVar7 & 0x1c) != 0) {
        uVar10 = (ulonglong)(((uint)(uVar6 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar8 = 0;
          pauVar8 = (undefined1 (*) [16])(*pauVar8 + 4);
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (0x1b < uVar7) {
        do {
          *pauVar8 = (undefined1  [16])0x0;
          pauVar8[1] = (undefined1  [16])0x0;
          pauVar8 = pauVar8 + 2;
        } while (pauVar8 != (undefined1 (*) [16])(param_1 + uVar6));
      }
    }
    uVar6 = (ulonglong)(uVar5 >> 3);
    bVar9 = -1 << ((byte)uVar5 & 7);
    bVar4 = (byte)uVar5 & 7;
    if ((uVar5 & 7) != 0) {
      param_1[uVar6 + 8] = (byte)(uVar3 >> (-bVar4 & 0x3f)) | param_1[uVar6 + 8] & bVar9;
    }
    uVar3 = uVar3 << bVar4;
    uVar3 = (ulonglong)(byte)((byte)uVar3 | param_1[uVar6] & ~bVar9) | uVar3 & 0xffffffffffffff00;
    *(ulonglong *)(param_1 + uVar6) = uVar3;
  }
  return (char)uVar3;
}

