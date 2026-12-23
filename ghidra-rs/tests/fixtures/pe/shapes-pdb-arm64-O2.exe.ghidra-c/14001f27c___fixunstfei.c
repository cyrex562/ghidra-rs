
undefined1
__fixunstfei(uchar *param_1,ulong64 param_2,compiler_rt_f128__struct_0_Abi__struct_1 *param_3)

{
  byte *pbVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ushort uVar5;
  uint uVar6;
  uchar *puVar7;
  ulonglong in_x3;
  ulonglong uVar8;
  byte bVar9;
  uint uVar10;
  longlong lVar11;
  ulonglong uVar12;
  int iVar13;
  ulonglong uVar14;
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  
  uVar6 = 1;
  if ((param_2 != 0) &&
     (uVar10 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar6 = uVar10 & 0x1ffff, (uVar10 & 0x1fff0) != 0)) {
    uVar6 = 0x10;
  }
  uVar10 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar10 = uVar10 + 1;
  }
  uVar6 = (uVar10 + uVar6) - 1 & -uVar6;
  uVar10 = uVar6 >> 2 & 0x3fff;
  if (uVar10 < 2) {
    puVar7 = param_1;
    if (uVar10 == 0) goto LAB_14001f534;
    if (uVar10 == 1) {
      uVar6 = __fixunstfsi(param_3);
      puVar7 = (uchar *)(ulonglong)uVar6;
      *(uint *)param_1 = uVar6;
      goto LAB_14001f534;
    }
  }
  else {
    if (uVar10 == 2) {
      puVar7 = (uchar *)__fixunstfdi(param_3);
      *(uchar **)param_1 = puVar7;
      goto LAB_14001f534;
    }
    if (uVar10 == 3) {
      auVar16 = (undefined1  [16])__fixunstfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      puVar7 = auVar16._0_8_;
      goto LAB_14001f534;
    }
    if (uVar10 == 4) {
      auVar16 = (undefined1  [16])__fixunstfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(int *)(param_1 + 0xc) = auVar16._12_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      puVar7 = auVar16._0_8_;
      goto LAB_14001f534;
    }
  }
  uVar5 = (ushort)(in_x3 >> 0x30);
  uVar10 = uVar5 & 0x7fff;
  uVar14 = (ulonglong)uVar6 & 0xffff;
  iVar13 = (int)uVar14;
  if (uVar10 - 1 < 0x7ffe) {
    if (uVar10 < 0x4070) {
      uVar10 = 0x406f;
    }
    if (0x406 < (uVar5 >> 4 & 0x7ff)) {
      __cmptf2(param_3,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                       (in_x3 & 0x8000ffffffffffff | 0x3ffe000000000000));
    }
    uVar12 = (ulonglong)(uVar10 + 0x7fffbf91 & 0x7fffffff);
    auVar16 = (undefined1  [16])__fixunstfti(param_3);
    if (iVar13 != 0) goto LAB_14001f420;
LAB_14001f44c:
    param_1 = (uchar *)0x1;
  }
  else {
    uVar12 = 0;
    auVar16 = (undefined1  [16])__fixunstfti(param_3);
    if (iVar13 == 0) goto LAB_14001f44c;
LAB_14001f420:
    uVar8 = 0;
    do {
      puVar7 = param_1 + uVar8;
      puVar7[0] = '\0';
      puVar7[1] = '\0';
      puVar7[2] = '\0';
      puVar7[3] = '\0';
      uVar8 = uVar8 + 4;
    } while (uVar14 != uVar8);
  }
  uVar14 = uVar12 & 7;
  pbVar1 = param_1 + (uVar12 >> 3);
  uVar8 = (auVar16._8_8_ & 0x1ffffffffffff) << uVar14;
  lVar11 = auVar16._0_8_ << uVar14;
  bVar9 = (byte)(uVar8 >> 0x30);
  uVar6 = (uint)uVar12 & 7;
  uVar8 = uVar8 | (auVar16._0_8_ >> 1) >> ((ulonglong)~(uint)uVar14 & 0x3f);
  if ((~(uint)uVar12 & 7) != 0) {
    bVar9 = pbVar1[0xe] & (byte)(-2 << (ulonglong)uVar6) | bVar9;
  }
  puVar7 = (uchar *)(uVar8 >> 0x10 & 0xffffffffff);
  pbVar1[0xe] = bVar9;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar8 >> 8 & 0xffffffffffff;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = puVar7;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar8 >> 0x18 & 0xffffffff;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar8 >> 0x20 & 0xffffff;
  auVar4._8_8_ = 0xffffffffffffffff;
  auVar4._0_8_ = 0x3130212011100100;
  auVar16 = a64_TBL(ZEXT816(0),auVar15,auVar16,auVar2,auVar3,auVar4);
  pbVar1[0xd] = (byte)(uVar8 >> 0x28);
  *pbVar1 = *pbVar1 & ((byte)(-1 << (ulonglong)uVar6) ^ 0xff) | (byte)lVar11;
  *(uint *)(pbVar1 + 9) = CONCAT13(auVar16[6],CONCAT12(auVar16[4],CONCAT11(auVar16[2],auVar16[0])));
  *(ulonglong *)(pbVar1 + 1) = CONCAT17((char)uVar8,(int7)((ulonglong)lVar11 >> 8));
LAB_14001f534:
  return (char)puVar7;
}

