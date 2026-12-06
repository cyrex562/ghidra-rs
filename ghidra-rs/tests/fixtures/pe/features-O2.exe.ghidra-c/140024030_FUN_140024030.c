
void FUN_140024030(undefined1 (*param_1) [16],ulonglong param_2,float10 *param_3)

{
  short sVar1;
  ushort uVar2;
  byte bVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  undefined1 (*pauVar7) [16];
  byte bVar8;
  ulonglong uVar9;
  float10 fVar10;
  float10 fVar11;
  ulonglong uVar12;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  float10 local_98;
  float10 local_88 [2];
  undefined4 local_68;
  ulonglong local_58;
  ushort uStack_50;
  
  local_98 = *param_3;
  if (param_2 == 0) {
    uVar4 = 1;
  }
  else {
    uVar2 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar6 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 0x10;
    if (uVar6 < 0x10) {
      uVar4 = uVar6;
    }
  }
  uVar4 = -uVar4 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar4) - 1 & 0xffff;
  uVar12 = (ulonglong)uVar4;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
    local_68 = (undefined4)(longlong)ROUND(local_98);
    *(undefined4 *)*param_1 = local_68;
    break;
  case 2:
    fVar10 = (float10)9.223372e+18;
    fVar11 = (float10)0;
    if (fVar10 <= local_98) {
      fVar11 = fVar10;
    }
    *(ulonglong *)*param_1 =
         (ulonglong)(fVar10 <= local_98) << 0x3f ^ (longlong)ROUND(local_98 - fVar11);
    break;
  case 3:
    local_88[0] = local_98;
    uVar12 = FUN_140024350((ulonglong *)local_88);
    *(ulonglong *)*param_1 = uVar12;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar12 = FUN_140024350((ulonglong *)&local_98);
    *(ulonglong *)*param_1 = uVar12;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uStack_50 = (ushort)((unkuint10)local_98 >> 0x40);
    uVar4 = 0;
    if ((uStack_50 - 1 & 0x7fff) < 0x7ffe) {
      uVar6 = uStack_50 & 0x7fff;
      uVar4 = 0x403e;
      if (0x403e < uVar6) {
        uVar4 = uVar6;
      }
      uVar4 = uVar4 + 0x7fffbfc2 & 0x7fffffff;
      if (0x403e < uVar6) {
        local_58 = SUB108(local_98,0);
        uVar2 = uStack_50 & 0x8000 | 0x3ffe;
        local_98 = (float10)CONCAT28(uVar2,local_58);
        if ((!NAN(local_98)) &&
           (uVar5 = (ulonglong)(uVar2 & 0x7fff),
           uVar5 < 0x8000 && (ulonglong)(0x7fffffffffffffff < local_58) <= 0x7fff - uVar5)) {
          local_98 = (float10)CONCAT28(uStack_50 & 0x8000 | 0x403e,local_58);
        }
      }
    }
    fVar10 = (float10)9.223372e+18;
    fVar11 = (float10)0;
    if (fVar10 <= local_98) {
      fVar11 = fVar10;
    }
    uVar5 = (ulonglong)(fVar10 <= local_98) << 0x3f ^ (longlong)ROUND(local_98 - fVar11);
    if (uVar12 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    else {
      uVar6 = (uint)(uVar12 - 4);
      pauVar7 = param_1;
      if ((~uVar6 & 0x1c) != 0) {
        uVar9 = (ulonglong)(((uint)(uVar12 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar7 = 0;
          pauVar7 = (undefined1 (*) [16])(*pauVar7 + 4);
          uVar9 = uVar9 - 1;
        } while (uVar9 != 0);
      }
      if (0x1b < uVar6) {
        do {
          *pauVar7 = (undefined1  [16])0x0;
          pauVar7[1] = (undefined1  [16])0x0;
          pauVar7 = pauVar7 + 2;
        } while (pauVar7 != (undefined1 (*) [16])(*param_1 + uVar12));
      }
    }
    uVar12 = (ulonglong)(uVar4 >> 3);
    bVar8 = -1 << ((byte)uVar4 & 7);
    bVar3 = (byte)uVar4 & 7;
    if ((uVar4 & 7) != 0) {
      (*param_1)[uVar12 + 8] = (byte)(uVar5 >> (-bVar3 & 0x3f)) | (*param_1)[uVar12 + 8] & bVar8;
    }
    uVar5 = uVar5 << bVar3;
    *(ulonglong *)(*param_1 + uVar12) =
         (ulonglong)(byte)((byte)uVar5 | (*param_1)[uVar12] & ~bVar8) | uVar5 & 0xffffffffffffff00;
  }
  return;
}

