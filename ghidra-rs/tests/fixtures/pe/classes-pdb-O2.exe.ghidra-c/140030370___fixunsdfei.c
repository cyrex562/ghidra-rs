
/* WARNING: Removing unreachable block (ram,0x000140030507) */

undefined1 __cdecl __fixunsdfei(uchar *param_1,ulong64 param_2,double param_3)

{
  short sVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  uint *puVar5;
  byte bVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  undefined1 (*pauVar10) [16];
  ulonglong uVar11;
  undefined4 extraout_XMM0_Da;
  undefined8 extraout_XMM0_Qa;
  undefined4 extraout_XMM0_Db;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  undefined4 in_XMM1_Da;
  undefined4 in_XMM1_Db;
  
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
  uVar4 = uVar4 >> 2;
  if (uVar4 < 5) {
    puVar5 = &switchD_140030402::switchdataD_1400602b8;
    switch(uVar4) {
    case 1:
      puVar5 = (uint *)(longlong)param_3;
      *(int *)param_1 = (int)puVar5;
      break;
    case 2:
      puVar5 = (uint *)(longlong)param_3;
      *(ulonglong *)param_1 =
           (longlong)(param_3 - 9.223372036854776e+18) & (longlong)puVar5 >> 0x3f |
           (ulonglong)puVar5;
      break;
    case 3:
      __fixunsdfti((ulong128 *)
                   ((longlong)&switchD_140030402::switchdataD_1400602b8 +
                   (longlong)(int)(&switchD_140030402::switchdataD_1400602b8)[uVar4]),
                   (double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
      puVar5 = (uint *)(ulonglong)extraout_XMM0_Dc;
      *(undefined4 *)param_1 = extraout_XMM0_Da;
      *(undefined4 *)(param_1 + 4) = extraout_XMM0_Db;
      *(uint *)(param_1 + 8) = extraout_XMM0_Dc;
      break;
    case 4:
      __fixunsdfti((ulong128 *)
                   ((longlong)&switchD_140030402::switchdataD_1400602b8 +
                   (longlong)(int)(&switchD_140030402::switchdataD_1400602b8)[uVar4]),
                   (double)CONCAT44(in_XMM1_Db,in_XMM1_Da));
      puVar5 = (uint *)(extraout_XMM0_Qb >> 0x20);
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
  }
  else {
    uVar4 = (uint)((ulonglong)param_3 >> 0x20);
    uVar8 = 0;
    if (((uVar4 >> 0x14) - 1 & 0x7ff) < 0x7fe) {
      uVar9 = uVar4 >> 0x14 & 0x7ff;
      uVar4 = 0x433;
      if (0x433 < uVar9) {
        uVar4 = uVar9;
      }
      uVar8 = uVar4 + 0x7ffffbcd & 0x7fffffff;
      if (0x433 < uVar9) {
        param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x4330000000000000);
      }
    }
    if (uVar7 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar4 = (uint)(uVar7 - 4);
      pauVar10 = (undefined1 (*) [16])param_1;
      if ((~uVar4 & 0x1c) != 0) {
        uVar11 = (ulonglong)(((uint)(uVar7 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar10 = 0;
          pauVar10 = (undefined1 (*) [16])(*pauVar10 + 4);
          uVar11 = uVar11 - 1;
        } while (uVar11 != 0);
      }
      if (0x1b < uVar4) {
        do {
          *pauVar10 = (undefined1  [16])0x0;
          pauVar10[1] = (undefined1  [16])0x0;
          pauVar10 = pauVar10 + 2;
        } while (pauVar10 != (undefined1 (*) [16])(param_1 + uVar7));
      }
    }
    bVar2 = (char)((byte)uVar8 << 5) >> 5;
    uVar11 = (ulonglong)(uVar8 >> 3);
    bVar6 = (byte)uVar8 & 7;
    uVar7 = (longlong)param_3 << bVar6 & 0xffffffffffffffU |
            (ulonglong)(~(-1 << bVar6) & param_1[uVar11]);
    if ((char)bVar2 < '\0') {
      bVar2 = bVar2 + 5 & 7;
      param_1[uVar11 + 7] =
           (byte)((ulonglong)(longlong)param_3 >> (0x35 - bVar2 & 0x3f)) |
           (param_1[uVar11 + 7] >> bVar2) << bVar2;
    }
    else if (bVar2 != 3) {
      uVar7 = uVar7 | (ulonglong)(-2 << (bVar2 & 7 | 4) & param_1[uVar11 + 6]) << 0x30;
    }
    puVar5 = (uint *)(uVar7 >> 0x10 & 0xffff);
    param_1[uVar11] = (uchar)uVar7;
    param_1[uVar11 + 1] = (uchar)(uVar7 >> 8);
    param_1[uVar11 + 2] = (uchar)puVar5;
    param_1[uVar11 + 3] = (uchar)(uVar7 >> 0x18);
    param_1[uVar11 + 4] = (uchar)(uVar7 >> 0x20);
    param_1[uVar11 + 5] = (uchar)(uVar7 >> 0x28);
    param_1[uVar11 + 6] = (uchar)(uVar7 >> 0x30);
  }
  return (char)puVar5;
}

