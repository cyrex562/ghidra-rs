
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010c8c) */
/* WARNING: Removing unreachable block (ram,0x00010c5c) */
/* WARNING: Removing unreachable block (ram,0x00010c28) */
/* WARNING: Removing unreachable block (ram,0x00010bcc) */
/* WARNING: Removing unreachable block (ram,0x00010bb0) */
/* WARNING: Removing unreachable block (ram,0x00010b80) */
/* WARNING: Removing unreachable block (ram,0x00010b38) */
/* WARNING: Removing unreachable block (ram,0x00010b04) */
/* WARNING: Removing unreachable block (ram,0x00010a9c) */
/* WARNING: Removing unreachable block (ram,0x00010a74) */
/* WARNING: Removing unreachable block (ram,0x00010a4c) */
/* WARNING: Removing unreachable block (ram,0x00010a28) */
/* WARNING: Removing unreachable block (ram,0x000109e8) */
/* WARNING: Removing unreachable block (ram,0x000109d8) */
/* WARNING: Removing unreachable block (ram,0x000109c4) */
/* WARNING: Removing unreachable block (ram,0x000109e0) */
/* WARNING: Removing unreachable block (ram,0x00010a10) */
/* WARNING: Removing unreachable block (ram,0x00010a44) */
/* WARNING: Removing unreachable block (ram,0x00010a58) */
/* WARNING: Removing unreachable block (ram,0x00010a90) */
/* WARNING: Removing unreachable block (ram,0x00010acc) */
/* WARNING: Removing unreachable block (ram,0x00010b24) */
/* WARNING: Removing unreachable block (ram,0x00010b6c) */
/* WARNING: Removing unreachable block (ram,0x00010b90) */
/* WARNING: Removing unreachable block (ram,0x00010bbc) */
/* WARNING: Removing unreachable block (ram,0x00010c1c) */
/* WARNING: Removing unreachable block (ram,0x00010c30) */
/* WARNING: Removing unreachable block (ram,0x00010c74) */
/* WARNING: Removing unreachable block (ram,0x00010ca4) */
/* WARNING: Removing unreachable block (ram,0x00010cb4) */
/* WARNING: Removing unreachable block (ram,0x00010d78) */
/* WARNING: Removing unreachable block (ram,0x000109b8) */
/* WARNING: Heritage AFTER dead removal. Example location: o1 : 0x00010a74 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint FUN_000109b8(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  uint extraout_o0;
  int iVar12;
  int iVar13;
  undefined8 in_o0_1;
  int iVar14;
  undefined4 *unaff_l3;
  int iVar15;
  int iVar16;
  int iVar17;
  int unaff_i0;
  int iVar18;
  int unaff_i1;
  int iVar19;
  double *pdVar20;
  int iVar21;
  uint uVar22;
  int iVar23;
  int unaff_fp;
  undefined4 uVar24;
  undefined4 extraout_fs1;
  undefined4 extraout_fs1_00;
  undefined4 extraout_fs1_01;
  double dVar25;
  
  FUN_000109b8();
  extraout_o0 = (uint)((ulonglong)in_o0_1 >> 0x20);
  *(uint *)(unaff_fp + -0x7c) = extraout_o0;
  FUN_000109c4();
  *(uint *)(unaff_fp + -0x80) = extraout_o0;
  FUN_000109d8(unaff_fp + -0x20);
  FUN_000109e0(unaff_fp + -0x20);
  *(uint *)(unaff_fp + -0x84) = extraout_o0;
  uVar24 = FUN_000109e8();
  *(ulonglong *)(unaff_fp + -0xa8) = CONCAT44(uVar24,extraout_fs1);
  if (1 < unaff_i0) {
    FUN_00010a10(*(undefined4 *)(unaff_i1 + 4));
    return extraout_o0;
  }
  FUN_00010a10(*unaff_l3);
  *(uint *)(unaff_fp + -0x88) = extraout_o0;
  FUN_00010a28(*unaff_l3);
  *(uint *)(unaff_fp + -0x8c) = extraout_o0;
  FUN_00010a44(unaff_fp + -0x44);
  FUN_00010a4c(unaff_fp + -0x44);
  *(uint *)(unaff_fp + -0x90) = extraout_o0;
  FUN_00010a58(unaff_fp + -0x24);
  *(uint *)(unaff_fp + -0x94) = extraout_o0;
  uVar24 = (undefined4)in_o0_1;
  FUN_00010a74(4,uVar24,2,3);
  *(uint *)(unaff_fp + -0x98) = extraout_o0;
  FUN_00010a90(*unaff_l3,uVar24,0x19);
  *(uint *)(unaff_fp + -0x9c) = extraout_o0;
  FUN_00010a9c(unaff_i0 * 0x14);
  *(uint *)(unaff_fp + -0xa0) = extraout_o0;
  FUN_00010acc(unaff_i0 % 3,uVar24,7);
  *(uint *)(unaff_fp + -0xac) = extraout_o0;
  uVar22 = 0;
  if (-3 < unaff_i0) {
    iVar19 = 0;
    uVar22 = 0;
    iVar23 = 0;
    if (0 < unaff_i0 + 2) {
      iVar23 = unaff_i0 + 2;
    }
    do {
      FUN_00010b04(uVar22);
      iVar19 = iVar19 + 1;
      uVar22 = extraout_o0;
    } while (iVar23 + 1 != iVar19);
  }
  FUN_00010b24();
  *(uint *)(unaff_fp + -0xb0) = extraout_o0;
  FUN_00010b38(1);
  pdVar20 = (double *)*unaff_l3;
  *(int *)(unaff_fp + -0x6c) = unaff_i0;
  dVar25 = *pdVar20;
  *(double *)(unaff_fp + -0xb8) = (double)*(int *)(unaff_fp + -0x6c);
  *(double *)(unaff_fp + -0x60) = (double)*(int *)(unaff_fp + -0x6c) * dVar25;
  iVar12 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x60) >> 0x20);
  FUN_00010b6c(iVar12);
  *(undefined8 *)(unaff_fp + -0x68) = *(undefined8 *)(unaff_fp + -0xb8);
  iVar14 = (int)*(undefined8 *)(unaff_fp + -0x68);
  iVar13 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x68) >> 0x20);
  uVar24 = FUN_00010b80(iVar13);
  *(ulonglong *)(unaff_fp + -0xb8) = CONCAT44(uVar24,extraout_fs1_00);
  uVar24 = FUN_00010b90(0x3fc00000);
  *(undefined4 *)(unaff_fp + -0xbc) = uVar24;
  uVar24 = FUN_00010bb0(0x3ff00000,iVar14,0x40140000,0,0x3fd00000,0);
  *(ulonglong *)(unaff_fp + -200) = CONCAT44(uVar24,extraout_fs1_01);
  uVar24 = FUN_00010bbc(0x3f800000);
  *(undefined4 *)(unaff_fp + -0xcc) = uVar24;
  FUN_00010bcc(0x11223344);
  *(int *)(unaff_fp + -0x78) = (int)*(float *)(unaff_fp + -0xcc);
  iVar15 = *(int *)(unaff_fp + -0x78);
  *(int *)(unaff_fp + -0x70) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + -0xa8) >> 0x20);
  iVar17 = *(int *)(unaff_fp + -0x70);
  *(int *)(unaff_fp + -0x74) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + -0xb8) +
             *(double *)(unaff_fp + -200) + (double)*(float *)(unaff_fp + -0xbc)) >> 0x20);
  iVar16 = *(int *)(unaff_fp + -0x74);
  FUN_00010c1c(uVar22);
  FUN_00010c28(uVar22);
  FUN_00010c30(unaff_i0 + 8);
  uVar24 = (undefined4)((ulonglong)*(undefined8 *)*unaff_l3 >> 0x20);
  FUN_00010c5c(uVar24,iVar14,unaff_i0 >> 0x1f);
  FUN_00010c74(uVar24,iVar14,unaff_i0 >> 0x1f);
  FUN_00010c8c(uVar24,iVar14,0,1000);
  FUN_00010ca4(unaff_i0 * -0x40);
  FUN_00010cac();
  iVar23 = iVar13;
  FUN_00010cb4();
  iVar19 = iVar13;
  FUN_00010cc0();
  iVar18 = *(int *)(unaff_fp + -0x7c);
  iVar1 = *(int *)(unaff_fp + -0x80);
  iVar2 = *(int *)(unaff_fp + -0x84);
  iVar3 = *(int *)(unaff_fp + -0x88);
  iVar4 = *(int *)(unaff_fp + -0x8c);
  iVar5 = *(int *)(unaff_fp + -0x90);
  iVar6 = *(int *)(unaff_fp + -0x94);
  iVar7 = *(int *)(unaff_fp + -0x98);
  iVar8 = *(int *)(unaff_fp + -0x9c);
  iVar9 = *(int *)(unaff_fp + -0xa0);
  iVar10 = *(int *)(unaff_fp + -0xac);
  iVar11 = *(int *)(unaff_fp + -0xb0);
  iVar21 = *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3);
  return iVar1 + iVar18 + iVar2 + iVar17 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 +
         iVar10 + iVar11 + extraout_o0 + iVar12 + iVar15 + iVar16 + iVar13 * 5 + iVar23 + iVar14 * 3
         + iVar19 + iVar21 & 0xff;
}

