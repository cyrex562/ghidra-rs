
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010c8c) */
/* WARNING: Removing unreachable block (ram,0x00010c5c) */
/* WARNING: Removing unreachable block (ram,0x00010c28) */
/* WARNING: Removing unreachable block (ram,0x00010bcc) */
/* WARNING: Removing unreachable block (ram,0x00010bb0) */
/* WARNING: Removing unreachable block (ram,0x00010bbc) */
/* WARNING: Removing unreachable block (ram,0x00010c1c) */
/* WARNING: Removing unreachable block (ram,0x00010c30) */
/* WARNING: Removing unreachable block (ram,0x00010c74) */
/* WARNING: Removing unreachable block (ram,0x00010ca4) */
/* WARNING: Removing unreachable block (ram,0x00010cb4) */
/* WARNING: Removing unreachable block (ram,0x00010d78) */
/* WARNING: Removing unreachable block (ram,0x00010b90) */

uint FUN_00010b90(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  undefined8 uVar9;
  undefined4 *unaff_l3;
  int iVar10;
  int iVar11;
  int iVar12;
  int unaff_l7;
  int unaff_i0;
  uint uVar13;
  int unaff_i1;
  int unaff_i2;
  int unaff_fp;
  undefined4 uVar14;
  undefined4 extraout_fs1;
  
  uVar14 = FUN_00010b90();
  *(undefined4 *)(unaff_fp + -0xbc) = uVar14;
  uVar14 = FUN_00010bb0(0x3ff00000,0,0x40140000,0,0x3fd00000,0);
  *(ulonglong *)(unaff_fp + -200) = CONCAT44(uVar14,extraout_fs1);
  uVar14 = FUN_00010bbc(0x3f800000);
  *(undefined4 *)(unaff_fp + -0xcc) = uVar14;
  iVar1 = 0x11223344;
  FUN_00010bcc(0x11223344);
  *(int *)(unaff_fp + -0x78) = (int)*(float *)(unaff_fp + -0xcc);
  iVar10 = *(int *)(unaff_fp + -0x78);
  *(int *)(unaff_fp + -0x70) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + -0xa8) >> 0x20);
  iVar12 = *(int *)(unaff_fp + -0x70);
  *(int *)(unaff_fp + -0x74) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + -0xb8) +
             *(double *)(unaff_fp + -200) + (double)*(float *)(unaff_fp + -0xbc)) >> 0x20);
  iVar11 = *(int *)(unaff_fp + -0x74);
  FUN_00010c1c();
  FUN_00010c28();
  iVar2 = unaff_i0 + 8;
  FUN_00010c30(iVar2);
  uVar9 = *(undefined8 *)*unaff_l3;
  iVar5 = (int)uVar9;
  FUN_00010c5c((int)((ulonglong)uVar9 >> 0x20),iVar5,unaff_i0 >> 0x1f);
  iVar6 = (int)uVar9;
  FUN_00010c74((int)((ulonglong)uVar9 >> 0x20),iVar6,unaff_i0 >> 0x1f);
  iVar7 = (int)uVar9;
  FUN_00010c8c((int)((ulonglong)uVar9 >> 0x20),iVar7,0,1000);
  iVar3 = unaff_i0 * -0x40;
  FUN_00010ca4(iVar3,0x80000000);
  iVar4 = iVar3;
  FUN_00010cac();
  iVar8 = iVar4;
  FUN_00010cb4();
  FUN_00010cc0();
  uVar13 = *(int *)(unaff_fp + -0x80) + *(int *)(unaff_fp + -0x7c) + *(int *)(unaff_fp + -0x84) +
           iVar12 + *(int *)(unaff_fp + -0x88) + *(int *)(unaff_fp + -0x8c) +
           *(int *)(unaff_fp + -0x90) + *(int *)(unaff_fp + -0x94) + *(int *)(unaff_fp + -0x98) +
           *(int *)(unaff_fp + -0x9c) + *(int *)(unaff_fp + -0xa0) + *(int *)(unaff_fp + -0xac) +
           *(int *)(unaff_fp + -0xb0) + unaff_l7 + unaff_i1 + iVar10 + iVar1 + iVar11 + unaff_i2 +
           iVar2 + iVar3 + iVar8 + iVar6 + iVar5 + iVar7 + iVar4 + unaff_i0 + *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3,uVar13);
  return uVar13 & 0xff;
}

