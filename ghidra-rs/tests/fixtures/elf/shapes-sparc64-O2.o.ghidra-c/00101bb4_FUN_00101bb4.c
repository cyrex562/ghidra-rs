
/* WARNING: Removing unreachable block (ram,0x00101c94) */
/* WARNING: Removing unreachable block (ram,0x00101c80) */
/* WARNING: Removing unreachable block (ram,0x00101c5c) */
/* WARNING: Removing unreachable block (ram,0x00101c3c) */
/* WARNING: Removing unreachable block (ram,0x00101c10) */
/* WARNING: Removing unreachable block (ram,0x00101c04) */
/* WARNING: Removing unreachable block (ram,0x00101c1c) */
/* WARNING: Removing unreachable block (ram,0x00101c4c) */
/* WARNING: Removing unreachable block (ram,0x00101c78) */
/* WARNING: Removing unreachable block (ram,0x00101c88) */
/* WARNING: Removing unreachable block (ram,0x00101d4c) */
/* WARNING: Removing unreachable block (ram,0x00101bb4) */

ulonglong FUN_00101bb4(longlong param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  int unaff_i0;
  ulonglong uVar11;
  longlong unaff_i1;
  longlong unaff_i2;
  longlong unaff_i3;
  ulonglong unaff_i4;
  ulonglong unaff_i5;
  longlong unaff_fp;
  
  FUN_00101bb4(param_1,unaff_i4 | unaff_i5);
  *(int *)(unaff_fp + 0x7bb) = (int)*(float *)(unaff_fp + 0x733);
  uVar1 = *(uint *)(unaff_fp + 0x7bb);
  *(int *)(unaff_fp + 0x7c3) = (int)((ulonglong)(longlong)*(double *)(unaff_fp + 0x76f) >> 0x20);
  uVar2 = *(uint *)(unaff_fp + 0x7c3);
  *(int *)(unaff_fp + 0x7bf) =
       (int)((ulonglong)
             (longlong)
             (*(double *)(unaff_fp + 0x747) +
             *(double *)(unaff_fp + 0x737) + (double)*(float *)(unaff_fp + 0x743)) >> 0x20);
  uVar3 = *(uint *)(unaff_fp + 0x7bf);
  FUN_00101c04();
  FUN_00101c10();
  lVar4 = (longlong)(unaff_i0 + 8);
  FUN_00101c1c(lVar4);
  lVar10 = *(longlong *)*unaff_l3;
  lVar5 = lVar10;
  FUN_00101c3c(lVar10);
  lVar6 = lVar10;
  FUN_00101c4c(lVar10);
  FUN_00101c5c(lVar10,1000);
  lVar7 = (longlong)(unaff_i0 * -0x40);
  FUN_00101c78(lVar7,0x80000000);
  lVar8 = lVar7;
  FUN_00101c80();
  lVar9 = lVar8;
  FUN_00101c88();
  FUN_00101c94();
  uVar11 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
           *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
           *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
           *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
           *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
           *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + unaff_i1 +
           (ulonglong)uVar1 + unaff_i3 + param_1 + (ulonglong)uVar3 + unaff_i2 + lVar4 + lVar7 +
           lVar8 + lVar6 + lVar5 + lVar10 + lVar9 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar11);
  return uVar11 & 0xff;
}

