
/* WARNING: Removing unreachable block (ram,0x000140023337) */

void FUN_1400231a0(undefined1 (*param_1) [16],ulonglong param_2)

{
  short sVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  byte bVar5;
  double dVar6;
  ulonglong uVar7;
  uint uVar8;
  undefined1 (*pauVar9) [16];
  ulonglong uVar10;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  undefined1 in_XMM2 [16];
  
  dVar6 = in_XMM2._0_8_;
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
  uVar7 = (ulonglong)uVar4;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
    *(int *)*param_1 = (int)(longlong)dVar6;
    break;
  case 2:
    *(longlong *)*param_1 =
         (longlong)(dVar6 - 9.223372036854776e+18) & (longlong)dVar6 >> 0x3f | (longlong)dVar6;
    break;
  case 3:
    uVar7 = FUN_140023490((ulonglong)dVar6);
    *(ulonglong *)*param_1 = uVar7;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar7 = FUN_140023490((ulonglong)dVar6);
    *(ulonglong *)*param_1 = uVar7;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar4 = 0;
    if (((in_XMM2._4_4_ >> 0x14) - 1 & 0x7ff) < 0x7fe) {
      uVar8 = in_XMM2._4_4_ >> 0x14 & 0x7ff;
      uVar4 = 0x433;
      if (0x433 < uVar8) {
        uVar4 = uVar8;
      }
      uVar4 = uVar4 + 0x7ffffbcd & 0x7fffffff;
      if (0x433 < uVar8) {
        dVar6 = (double)((ulonglong)dVar6 & 0x800fffffffffffff | 0x4330000000000000);
      }
    }
    if (uVar7 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    else {
      uVar8 = (uint)(uVar7 - 4);
      pauVar9 = param_1;
      if ((~uVar8 & 0x1c) != 0) {
        uVar10 = (ulonglong)(((uint)(uVar7 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar9 = 0;
          pauVar9 = (undefined1 (*) [16])(*pauVar9 + 4);
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (0x1b < uVar8) {
        do {
          *pauVar9 = (undefined1  [16])0x0;
          pauVar9[1] = (undefined1  [16])0x0;
          pauVar9 = pauVar9 + 2;
        } while (pauVar9 != (undefined1 (*) [16])(*param_1 + uVar7));
      }
    }
    bVar2 = (char)((byte)uVar4 << 5) >> 5;
    uVar10 = (ulonglong)(uVar4 >> 3);
    bVar5 = (byte)uVar4 & 7;
    uVar7 = (longlong)dVar6 << bVar5 & 0xffffffffffffffU |
            (ulonglong)(byte)(~(-1 << bVar5) & (*param_1)[uVar10]);
    if ((char)bVar2 < '\0') {
      bVar2 = bVar2 + 5 & 7;
      (*param_1)[uVar10 + 7] =
           (byte)((ulonglong)(longlong)dVar6 >> (0x35 - bVar2 & 0x3f)) |
           ((byte)(*param_1)[uVar10 + 7] >> bVar2) << bVar2;
    }
    else if (bVar2 != 3) {
      uVar7 = uVar7 | (ulonglong)(byte)(-2 << (bVar2 & 7 | 4) & (*param_1)[uVar10 + 6]) << 0x30;
    }
    (*param_1)[uVar10] = (char)uVar7;
    (*param_1)[uVar10 + 1] = (char)(uVar7 >> 8);
    (*param_1)[uVar10 + 2] = (char)(uVar7 >> 0x10);
    (*param_1)[uVar10 + 3] = (char)(uVar7 >> 0x18);
    (*param_1)[uVar10 + 4] = (char)(uVar7 >> 0x20);
    (*param_1)[uVar10 + 5] = (char)(uVar7 >> 0x28);
    (*param_1)[uVar10 + 6] = (char)(uVar7 >> 0x30);
  }
  return;
}

