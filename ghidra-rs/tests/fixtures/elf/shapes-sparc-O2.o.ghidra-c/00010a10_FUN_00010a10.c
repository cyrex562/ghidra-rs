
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
/* WARNING: Removing unreachable block (ram,0x00010a10) */
/* WARNING: Heritage AFTER dead removal. Example location: o1 : 0x00010a74 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint FUN_00010a10(void)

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
  int extraout_o0;
  int iVar11;
  int iVar12;
  undefined8 in_o0_1;
  int iVar13;
  undefined4 *unaff_l3;
  int iVar14;
  int iVar15;
  int iVar16;
  int unaff_i0;
  int iVar17;
  int iVar18;
  double *pdVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int unaff_fp;
  undefined4 uVar23;
  undefined4 extraout_fs1;
  undefined4 extraout_fs1_00;
  double dVar24;
  
  FUN_00010a10();
  extraout_o0 = (int)((ulonglong)in_o0_1 >> 0x20);
  *(int *)(unaff_fp + -0x88) = extraout_o0;
  FUN_00010a28(*unaff_l3);
  *(int *)(unaff_fp + -0x8c) = extraout_o0;
  FUN_00010a44(unaff_fp + -0x44);
  FUN_00010a4c(unaff_fp + -0x44);
  *(int *)(unaff_fp + -0x90) = extraout_o0;
  FUN_00010a58(unaff_fp + -0x24);
  *(int *)(unaff_fp + -0x94) = extraout_o0;
  uVar23 = (undefined4)in_o0_1;
  FUN_00010a74(4,uVar23,2,3);
  *(int *)(unaff_fp + -0x98) = extraout_o0;
  FUN_00010a90(*unaff_l3,uVar23,0x19);
  *(int *)(unaff_fp + -0x9c) = extraout_o0;
  FUN_00010a9c(unaff_i0 * 0x14);
  *(int *)(unaff_fp + -0xa0) = extraout_o0;
  FUN_00010acc(unaff_i0 % 3,uVar23,7);
  *(int *)(unaff_fp + -0xac) = extraout_o0;
  iVar21 = 0;
  if (-3 < unaff_i0) {
    iVar18 = 0;
    iVar21 = 0;
    iVar22 = 0;
    if (0 < unaff_i0 + 2) {
      iVar22 = unaff_i0 + 2;
    }
    do {
      FUN_00010b04(iVar21);
      iVar18 = iVar18 + 1;
      iVar21 = extraout_o0;
    } while (iVar22 + 1 != iVar18);
  }
  FUN_00010b24();
  *(int *)(unaff_fp + -0xb0) = extraout_o0;
  FUN_00010b38(1);
  pdVar19 = (double *)*unaff_l3;
  *(int *)(unaff_fp + -0x6c) = unaff_i0;
  dVar24 = *pdVar19;
  *(double *)(unaff_fp + -0xb8) = (double)*(int *)(unaff_fp + -0x6c);
  *(double *)(unaff_fp + -0x60) = (double)*(int *)(unaff_fp + -0x6c) * dVar24;
  iVar11 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x60) >> 0x20);
  FUN_00010b6c(iVar11);
  *(undefined8 *)(unaff_fp + -0x68) = *(undefined8 *)(unaff_fp + -0xb8);
  iVar13 = (int)*(undefined8 *)(unaff_fp + -0x68);
  iVar12 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x68) >> 0x20);
  uVar23 = FUN_00010b80(iVar12);
  *(ulonglong *)(unaff_fp + -0xb8) = CONCAT44(uVar23,extraout_fs1);
  uVar23 = FUN_00010b90(0x3fc00000);
  *(undefined4 *)(unaff_fp + -0xbc) = uVar23;
  uVar23 = FUN_00010bb0(0x3ff00000,iVar13,0x40140000,0,0x3fd00000,0);
  *(ulonglong *)(unaff_fp + -200) = CONCAT44(uVar23,extraout_fs1_00);
  uVar23 = FUN_00010bbc(0x3f800000);
  *(undefined4 *)(unaff_fp + -0xcc) = uVar23;
  FUN_00010bcc(0x11223344);
  *(int *)(unaff_fp + -0x78) = (int)*(float *)(unaff_fp + -0xcc);
  iVar14 = *(int *)(unaff_fp + -0x78);
  *(int *)(unaff_fp + -0x70) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + -0xa8) >> 0x20);
  iVar16 = *(int *)(unaff_fp + -0x70);
  *(int *)(unaff_fp + -0x74) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + -0xb8) +
             *(double *)(unaff_fp + -200) + (double)*(float *)(unaff_fp + -0xbc)) >> 0x20);
  iVar15 = *(int *)(unaff_fp + -0x74);
  FUN_00010c1c(iVar21);
  FUN_00010c28(iVar21);
  FUN_00010c30(unaff_i0 + 8);
  uVar23 = (undefined4)((ulonglong)*(undefined8 *)*unaff_l3 >> 0x20);
  FUN_00010c5c(uVar23,iVar13,unaff_i0 >> 0x1f);
  FUN_00010c74(uVar23,iVar13,unaff_i0 >> 0x1f);
  FUN_00010c8c(uVar23,iVar13,0,1000);
  FUN_00010ca4(unaff_i0 * -0x40);
  FUN_00010cac();
  iVar21 = iVar12;
  FUN_00010cb4();
  iVar22 = iVar12;
  FUN_00010cc0();
  iVar17 = *(int *)(unaff_fp + -0x7c);
  iVar18 = *(int *)(unaff_fp + -0x80);
  iVar1 = *(int *)(unaff_fp + -0x84);
  iVar2 = *(int *)(unaff_fp + -0x88);
  iVar3 = *(int *)(unaff_fp + -0x8c);
  iVar4 = *(int *)(unaff_fp + -0x90);
  iVar5 = *(int *)(unaff_fp + -0x94);
  iVar6 = *(int *)(unaff_fp + -0x98);
  iVar7 = *(int *)(unaff_fp + -0x9c);
  iVar8 = *(int *)(unaff_fp + -0xa0);
  iVar9 = *(int *)(unaff_fp + -0xac);
  iVar10 = *(int *)(unaff_fp + -0xb0);
  iVar20 = *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3);
  return iVar18 + iVar17 + iVar1 + iVar16 + iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 +
         iVar9 + iVar10 + extraout_o0 + iVar11 + iVar14 + iVar15 + iVar12 * 5 + iVar21 + iVar13 * 3
         + iVar22 + iVar20 & 0xff;
}

