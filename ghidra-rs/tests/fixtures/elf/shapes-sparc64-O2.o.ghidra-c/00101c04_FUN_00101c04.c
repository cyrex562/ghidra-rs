
/* WARNING: Removing unreachable block (ram,0x00101c94) */
/* WARNING: Removing unreachable block (ram,0x00101c80) */
/* WARNING: Removing unreachable block (ram,0x00101c5c) */
/* WARNING: Removing unreachable block (ram,0x00101c3c) */
/* WARNING: Removing unreachable block (ram,0x00101c10) */
/* WARNING: Removing unreachable block (ram,0x00101c1c) */
/* WARNING: Removing unreachable block (ram,0x00101c4c) */
/* WARNING: Removing unreachable block (ram,0x00101c78) */
/* WARNING: Removing unreachable block (ram,0x00101c88) */
/* WARNING: Removing unreachable block (ram,0x00101d4c) */
/* WARNING: Removing unreachable block (ram,0x00101c04) */

ulonglong FUN_00101c04(void)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  longlong unaff_l4;
  longlong unaff_l5;
  longlong unaff_l6;
  int unaff_i0;
  ulonglong uVar8;
  longlong unaff_i1;
  longlong unaff_i2;
  longlong unaff_i3;
  longlong unaff_i4;
  longlong unaff_fp;
  
  FUN_00101c04();
  FUN_00101c10();
  lVar1 = (longlong)(unaff_i0 + 8);
  FUN_00101c1c(lVar1);
  lVar7 = *(longlong *)*unaff_l3;
  lVar2 = lVar7;
  FUN_00101c3c(lVar7);
  lVar3 = lVar7;
  FUN_00101c4c(lVar7);
  FUN_00101c5c(lVar7,1000);
  lVar4 = (longlong)(unaff_i0 * -0x40);
  FUN_00101c78(lVar4,0x80000000);
  lVar5 = lVar4;
  FUN_00101c80();
  lVar6 = lVar5;
  FUN_00101c88();
  FUN_00101c94();
  uVar8 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + unaff_l6 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + unaff_i1 + unaff_l4 +
          unaff_i3 + unaff_i4 + unaff_l5 + unaff_i2 + lVar1 + lVar4 + lVar5 + lVar3 + lVar2 + lVar7
          + lVar6 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar8);
  return uVar8 & 0xff;
}

