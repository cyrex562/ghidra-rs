
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010cb4) */
/* WARNING: Removing unreachable block (ram,0x00010d78) */
/* WARNING: Removing unreachable block (ram,0x00010ca4) */

uint FUN_00010ca4(int param_1)

{
  int iVar1;
  int iVar2;
  int unaff_l2;
  undefined4 *unaff_l3;
  int unaff_l4;
  int unaff_l5;
  int unaff_l6;
  int unaff_l7;
  int unaff_i0;
  uint uVar3;
  int unaff_i1;
  int unaff_i2;
  int unaff_i3;
  int unaff_i4;
  int unaff_fp;
  
  FUN_00010ca4();
  iVar1 = param_1;
  FUN_00010cac();
  iVar2 = iVar1;
  FUN_00010cb4();
  FUN_00010cc0();
  uVar3 = *(int *)(unaff_fp + -0x80) + *(int *)(unaff_fp + -0x7c) + *(int *)(unaff_fp + -0x84) +
          unaff_l6 + *(int *)(unaff_fp + -0x88) + *(int *)(unaff_fp + -0x8c) +
          *(int *)(unaff_fp + -0x90) + *(int *)(unaff_fp + -0x94) + *(int *)(unaff_fp + -0x98) +
          *(int *)(unaff_fp + -0x9c) + *(int *)(unaff_fp + -0xa0) + *(int *)(unaff_fp + -0xac) +
          *(int *)(unaff_fp + -0xb0) + unaff_l7 + unaff_i1 + unaff_l4 + unaff_i3 + unaff_l5 +
          unaff_i4 + unaff_i2 + param_1 + iVar1 + unaff_l2 + iVar2 + unaff_i0 + *(int *)*unaff_l3;
  FUN_00010d78(*unaff_l3,uVar3);
  return uVar3 & 0xff;
}

