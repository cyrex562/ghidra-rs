
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010c8c) */
/* WARNING: Removing unreachable block (ram,0x00010c5c) */
/* WARNING: Removing unreachable block (ram,0x00010c28) */
/* WARNING: Removing unreachable block (ram,0x00010c30) */
/* WARNING: Removing unreachable block (ram,0x00010c74) */
/* WARNING: Removing unreachable block (ram,0x00010ca4) */
/* WARNING: Removing unreachable block (ram,0x00010cb4) */
/* WARNING: Removing unreachable block (ram,0x00010d78) */
/* WARNING: Removing unreachable block (ram,0x00010c1c) */

uint FUN_00010c1c(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  undefined4 *unaff_l3;
  int unaff_l4;
  int unaff_l5;
  int unaff_l6;
  int unaff_l7;
  int unaff_i0;
  uint uVar9;
  int unaff_i1;
  int unaff_i2;
  int unaff_i3;
  int unaff_fp;
  
  FUN_00010c1c();
  FUN_00010c28();
  iVar1 = unaff_i0 + 8;
  FUN_00010c30(iVar1);
  uVar8 = *(undefined8 *)*unaff_l3;
  iVar4 = (int)uVar8;
  FUN_00010c5c((int)((ulonglong)uVar8 >> 0x20),iVar4,unaff_i0 >> 0x1f);
  iVar5 = (int)uVar8;
  FUN_00010c74((int)((ulonglong)uVar8 >> 0x20),iVar5,unaff_i0 >> 0x1f);
  iVar6 = (int)uVar8;
  FUN_00010c8c((int)((ulonglong)uVar8 >> 0x20),iVar6,0,1000);
  iVar2 = unaff_i0 * -0x40;
  FUN_00010ca4(iVar2,0x80000000);
  iVar3 = iVar2;
  FUN_00010cac();
  iVar7 = iVar3;
  FUN_00010cb4();
  FUN_00010cc0();
  uVar9 = *(int *)(unaff_fp + -0x80) + *(int *)(unaff_fp + -0x7c) + *(int *)(unaff_fp + -0x84) +
          unaff_l6 + *(int *)(unaff_fp + -0x88) + *(int *)(unaff_fp + -0x8c) +
          *(int *)(unaff_fp + -0x90) + *(int *)(unaff_fp + -0x94) + *(int *)(unaff_fp + -0x98) +
          *(int *)(unaff_fp + -0x9c) + *(int *)(unaff_fp + -0xa0) + *(int *)(unaff_fp + -0xac) +
          *(int *)(unaff_fp + -0xb0) + unaff_l7 + unaff_i1 + unaff_l4 + unaff_i3 + unaff_l5 +
          unaff_i2 + iVar1 + iVar2 + iVar7 + iVar5 + iVar4 + iVar6 + iVar3 + unaff_i0 +
          *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3,uVar9);
  return uVar9 & 0xff;
}

