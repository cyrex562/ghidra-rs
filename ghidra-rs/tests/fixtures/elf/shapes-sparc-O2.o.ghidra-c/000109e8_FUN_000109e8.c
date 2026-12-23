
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
/* WARNING: Removing unreachable block (ram,0x000109e8) */
/* WARNING: Heritage AFTER dead removal. Example location: o1 : 0x00010a74 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint FUN_000109e8(void)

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
  uint uVar12;
  int iVar13;
  int iVar14;
  undefined8 in_o0_1;
  int iVar15;
  undefined4 *unaff_l3;
  int iVar16;
  int iVar17;
  int iVar18;
  int unaff_i0;
  int iVar19;
  int unaff_i1;
  int iVar20;
  double *pdVar21;
  int iVar22;
  uint uVar23;
  int iVar24;
  int unaff_fp;
  undefined4 uVar25;
  undefined4 extraout_fs1;
  undefined4 extraout_fs1_00;
  undefined4 extraout_fs1_01;
  double dVar26;
  
  uVar12 = (uint)((ulonglong)in_o0_1 >> 0x20);
  *(uint *)(unaff_fp + -0x84) = uVar12;
  uVar25 = FUN_000109e8();
  *(ulonglong *)(unaff_fp + -0xa8) = CONCAT44(uVar25,extraout_fs1);
  if (1 < unaff_i0) {
    FUN_00010a10(*(undefined4 *)(unaff_i1 + 4));
    return uVar12;
  }
  FUN_00010a10(*unaff_l3);
  *(uint *)(unaff_fp + -0x88) = uVar12;
  FUN_00010a28(*unaff_l3);
  *(uint *)(unaff_fp + -0x8c) = uVar12;
  FUN_00010a44(unaff_fp + -0x44);
  FUN_00010a4c(unaff_fp + -0x44);
  *(uint *)(unaff_fp + -0x90) = uVar12;
  FUN_00010a58(unaff_fp + -0x24);
  *(uint *)(unaff_fp + -0x94) = uVar12;
  uVar25 = (undefined4)in_o0_1;
  FUN_00010a74(4,uVar25,2,3);
  *(uint *)(unaff_fp + -0x98) = uVar12;
  FUN_00010a90(*unaff_l3,uVar25,0x19);
  *(uint *)(unaff_fp + -0x9c) = uVar12;
  FUN_00010a9c(unaff_i0 * 0x14);
  *(uint *)(unaff_fp + -0xa0) = uVar12;
  FUN_00010acc(unaff_i0 % 3,uVar25,7);
  *(uint *)(unaff_fp + -0xac) = uVar12;
  uVar23 = 0;
  if (-3 < unaff_i0) {
    iVar20 = 0;
    iVar24 = 0;
    if (0 < unaff_i0 + 2) {
      iVar24 = unaff_i0 + 2;
    }
    uVar23 = 0;
    do {
      FUN_00010b04(uVar23);
      iVar20 = iVar20 + 1;
      uVar23 = uVar12;
    } while (iVar24 + 1 != iVar20);
  }
  FUN_00010b24();
  *(uint *)(unaff_fp + -0xb0) = uVar12;
  FUN_00010b38(1);
  pdVar21 = (double *)*unaff_l3;
  *(int *)(unaff_fp + -0x6c) = unaff_i0;
  dVar26 = *pdVar21;
  *(double *)(unaff_fp + -0xb8) = (double)*(int *)(unaff_fp + -0x6c);
  *(double *)(unaff_fp + -0x60) = (double)*(int *)(unaff_fp + -0x6c) * dVar26;
  iVar13 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x60) >> 0x20);
  FUN_00010b6c(iVar13);
  *(undefined8 *)(unaff_fp + -0x68) = *(undefined8 *)(unaff_fp + -0xb8);
  iVar15 = (int)*(undefined8 *)(unaff_fp + -0x68);
  iVar14 = (int)((ulonglong)*(undefined8 *)(unaff_fp + -0x68) >> 0x20);
  uVar25 = FUN_00010b80(iVar14);
  *(ulonglong *)(unaff_fp + -0xb8) = CONCAT44(uVar25,extraout_fs1_00);
  uVar25 = FUN_00010b90(0x3fc00000);
  *(undefined4 *)(unaff_fp + -0xbc) = uVar25;
  uVar25 = FUN_00010bb0(0x3ff00000,iVar15,0x40140000,0,0x3fd00000,0);
  *(ulonglong *)(unaff_fp + -200) = CONCAT44(uVar25,extraout_fs1_01);
  uVar25 = FUN_00010bbc(0x3f800000);
  *(undefined4 *)(unaff_fp + -0xcc) = uVar25;
  FUN_00010bcc(0x11223344);
  *(int *)(unaff_fp + -0x78) = (int)*(float *)(unaff_fp + -0xcc);
  iVar16 = *(int *)(unaff_fp + -0x78);
  *(int *)(unaff_fp + -0x70) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + -0xa8) >> 0x20);
  iVar18 = *(int *)(unaff_fp + -0x70);
  *(int *)(unaff_fp + -0x74) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + -0xb8) +
             *(double *)(unaff_fp + -200) + (double)*(float *)(unaff_fp + -0xbc)) >> 0x20);
  iVar17 = *(int *)(unaff_fp + -0x74);
  FUN_00010c1c(uVar23);
  FUN_00010c28(uVar23);
  FUN_00010c30(unaff_i0 + 8);
  uVar25 = (undefined4)((ulonglong)*(undefined8 *)*unaff_l3 >> 0x20);
  FUN_00010c5c(uVar25,iVar15,unaff_i0 >> 0x1f);
  FUN_00010c74(uVar25,iVar15,unaff_i0 >> 0x1f);
  FUN_00010c8c(uVar25,iVar15,0,1000);
  FUN_00010ca4(unaff_i0 * -0x40);
  FUN_00010cac();
  iVar24 = iVar14;
  FUN_00010cb4();
  iVar20 = iVar14;
  FUN_00010cc0();
  iVar19 = *(int *)(unaff_fp + -0x7c);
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
  return iVar1 + iVar19 + iVar2 + iVar18 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 +
         iVar10 + iVar11 + uVar12 + iVar13 + iVar16 + iVar17 + iVar14 * 5 + iVar24 + iVar15 * 3 +
         iVar20 + iVar22 & 0xff;
}

