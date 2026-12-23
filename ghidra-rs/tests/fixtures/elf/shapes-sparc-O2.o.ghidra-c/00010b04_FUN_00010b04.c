
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010c8c) */
/* WARNING: Removing unreachable block (ram,0x00010c5c) */
/* WARNING: Removing unreachable block (ram,0x00010c28) */
/* WARNING: Removing unreachable block (ram,0x00010bcc) */
/* WARNING: Removing unreachable block (ram,0x00010bb0) */
/* WARNING: Removing unreachable block (ram,0x00010b80) */
/* WARNING: Removing unreachable block (ram,0x00010b38) */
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
/* WARNING: Removing unreachable block (ram,0x00010b04) */
/* WARNING: Heritage AFTER dead removal. Example location: o1 : 0x00010bb0 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint FUN_00010b04(void)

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
  int extraout_o0;
  int iVar12;
  int iVar13;
  undefined8 in_o0_1;
  int iVar14;
  int iVar15;
  int iVar16;
  undefined4 *unaff_l3;
  int iVar17;
  int iVar18;
  int iVar19;
  int unaff_i0;
  int iVar20;
  int unaff_i1;
  double *pdVar21;
  int iVar22;
  int unaff_i2;
  int unaff_i3;
  int unaff_fp;
  undefined4 uVar23;
  undefined4 extraout_fs1;
  undefined4 extraout_fs1_00;
  double dVar24;
  
  do {
    FUN_00010b04(unaff_i2);
    extraout_o0 = (int)((ulonglong)in_o0_1 >> 0x20);
    unaff_i1 = unaff_i1 + 1;
    unaff_i2 = extraout_o0;
  } while (unaff_i3 != unaff_i1);
  FUN_00010b24();
  *(int *)(unaff_fp + -0xb0) = extraout_o0;
  FUN_00010b38(1);
  pdVar21 = (double *)*unaff_l3;
  *(int *)(unaff_fp + -0x6c) = unaff_i0;
  dVar24 = *pdVar21;
  *(double *)(unaff_fp + -0xb8) = (double)*(int *)(unaff_fp + -0x6c);
  *(double *)(unaff_fp + -0x60) = (double)*(int *)(unaff_fp + -0x6c) * dVar24;
  iVar12 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x60) >> 0x20);
  FUN_00010b6c(iVar12);
  *(undefined8 *)(unaff_fp + -0x68) = *(undefined8 *)(unaff_fp + -0xb8);
  iVar14 = (int)*(undefined8 *)(unaff_fp + -0x68);
  iVar13 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x68) >> 0x20);
  uVar23 = FUN_00010b80(iVar13);
  *(ulonglong *)(unaff_fp + -0xb8) = CONCAT44(uVar23,extraout_fs1);
  uVar23 = FUN_00010b90(0x3fc00000);
  *(undefined4 *)(unaff_fp + -0xbc) = uVar23;
  uVar23 = FUN_00010bb0(0x3ff00000,iVar14,0x40140000,0,0x3fd00000,0);
  *(ulonglong *)(unaff_fp + -200) = CONCAT44(uVar23,extraout_fs1_00);
  uVar23 = FUN_00010bbc(0x3f800000);
  *(undefined4 *)(unaff_fp + -0xcc) = uVar23;
  FUN_00010bcc(0x11223344);
  *(int *)(unaff_fp + -0x78) = (int)*(float *)(unaff_fp + -0xcc);
  iVar17 = *(int *)(unaff_fp + -0x78);
  *(int *)(unaff_fp + -0x70) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + -0xa8) >> 0x20);
  iVar19 = *(int *)(unaff_fp + -0x70);
  *(int *)(unaff_fp + -0x74) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + -0xb8) +
             *(double *)(unaff_fp + -200) + (double)*(float *)(unaff_fp + -0xbc)) >> 0x20);
  iVar18 = *(int *)(unaff_fp + -0x74);
  FUN_00010c1c(extraout_o0);
  FUN_00010c28(extraout_o0);
  FUN_00010c30(unaff_i0 + 8);
  uVar23 = (undefined4)((ulonglong)*(undefined8 *)*unaff_l3 >> 0x20);
  FUN_00010c5c(uVar23,iVar14,unaff_i0 >> 0x1f);
  FUN_00010c74(uVar23,iVar14,unaff_i0 >> 0x1f);
  FUN_00010c8c(uVar23,iVar14,0,1000);
  FUN_00010ca4(unaff_i0 * -0x40);
  FUN_00010cac();
  iVar15 = iVar13;
  FUN_00010cb4();
  iVar16 = iVar13;
  FUN_00010cc0();
  iVar20 = *(int *)(unaff_fp + -0x7c);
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
  iVar22 = *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3);
  return iVar1 + iVar20 + iVar2 + iVar19 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 +
         iVar10 + iVar11 + extraout_o0 + iVar12 + iVar17 + iVar18 + iVar13 * 5 + iVar15 + iVar14 * 3
         + iVar16 + iVar22 & 0xff;
}

