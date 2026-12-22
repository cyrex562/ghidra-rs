
/* WARNING: Removing unreachable block (ram,0x00101c94) */
/* WARNING: Removing unreachable block (ram,0x00101d4c) */
/* WARNING: Removing unreachable block (ram,0x00101c88) */

ulonglong FUN_00101c88(longlong param_1)

{
  longlong lVar1;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  longlong unaff_l4;
  longlong unaff_l5;
  longlong unaff_l6;
  longlong unaff_l7;
  longlong unaff_i0;
  ulonglong uVar2;
  longlong unaff_i1;
  longlong unaff_i2;
  longlong unaff_i3;
  longlong unaff_i4;
  longlong unaff_i5;
  longlong unaff_fp;
  
  lVar1 = param_1;
  FUN_00101c88();
  FUN_00101c94();
  uVar2 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + unaff_l6 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + unaff_i1 + unaff_l4 +
          unaff_i3 + unaff_i4 + unaff_l5 + unaff_i5 + unaff_i2 + unaff_i0 + param_1 + unaff_l7 +
          lVar1 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar2);
  return uVar2 & 0xff;
}

