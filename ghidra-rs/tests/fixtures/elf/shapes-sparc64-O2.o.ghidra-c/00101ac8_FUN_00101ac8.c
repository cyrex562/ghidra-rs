
/* WARNING: Removing unreachable block (ram,0x00101c94) */
/* WARNING: Removing unreachable block (ram,0x00101c80) */
/* WARNING: Removing unreachable block (ram,0x00101c5c) */
/* WARNING: Removing unreachable block (ram,0x00101c3c) */
/* WARNING: Removing unreachable block (ram,0x00101c10) */
/* WARNING: Removing unreachable block (ram,0x00101bb4) */
/* WARNING: Removing unreachable block (ram,0x00101b74) */
/* WARNING: Removing unreachable block (ram,0x00101b30) */
/* WARNING: Removing unreachable block (ram,0x00101b08) */
/* WARNING: Removing unreachable block (ram,0x00101adc) */
/* WARNING: Removing unreachable block (ram,0x00101b14) */
/* WARNING: Removing unreachable block (ram,0x00101b68) */
/* WARNING: Removing unreachable block (ram,0x00101b84) */
/* WARNING: Removing unreachable block (ram,0x00101c04) */
/* WARNING: Removing unreachable block (ram,0x00101c1c) */
/* WARNING: Removing unreachable block (ram,0x00101c4c) */
/* WARNING: Removing unreachable block (ram,0x00101c78) */
/* WARNING: Removing unreachable block (ram,0x00101c88) */
/* WARNING: Removing unreachable block (ram,0x00101d4c) */
/* WARNING: Removing unreachable block (ram,0x00101ac8) */

ulonglong FUN_00101ac8(undefined8 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  uint unaff_i0;
  longlong unaff_i1;
  double *pdVar13;
  longlong unaff_i2;
  longlong unaff_fp;
  undefined4 uVar14;
  undefined8 uVar15;
  double dVar16;
  
  FUN_00101ac8();
  *(undefined8 *)(unaff_fp + 0x757) = param_1;
  FUN_00101adc();
  pdVar13 = (double *)*unaff_l3;
  *(uint *)(unaff_fp + 0x7c7) = unaff_i0;
  dVar16 = *pdVar13;
  *(longlong *)(unaff_fp + 0x74f) = unaff_i1;
  *(double *)(unaff_fp + 0x747) = (double)*(int *)(unaff_fp + 0x7c7);
  FUN_00101b08((double)*(int *)(unaff_fp + 0x7c7) * dVar16);
  uVar15 = *(undefined8 *)(unaff_fp + 0x747);
  FUN_00101b14();
  *(undefined8 *)(unaff_fp + 0x747) = uVar15;
  uVar14 = (undefined4)((ulonglong)uVar15 >> 0x20);
  FUN_00101b30();
  *(undefined4 *)(unaff_fp + 0x743) = uVar14;
  uVar15 = *(undefined8 *)*unaff_l3;
  FUN_00101b68(uVar15,*(undefined8 *)*unaff_l3,*(undefined8 *)*unaff_l3);
  *(undefined8 *)(unaff_fp + 0x737) = uVar15;
  FUN_00101b74(0x3f800000);
  *(int *)(unaff_fp + 0x733) = (int)((ulonglong)uVar15 >> 0x20);
  lVar4 = 0x11223344;
  FUN_00101b84(0x11223344);
  uVar5 = (ulonglong)unaff_i0 << 0x20 | 2;
  FUN_00101bb4(uVar5,(ulonglong)(unaff_i0 + 1) | 0x500000000);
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
  lVar6 = (longlong)(int)(unaff_i0 + 8);
  FUN_00101c1c(lVar6);
  lVar12 = *(longlong *)*unaff_l3;
  lVar7 = lVar12;
  FUN_00101c3c(lVar12);
  lVar8 = lVar12;
  FUN_00101c4c(lVar12);
  FUN_00101c5c(lVar12,1000);
  lVar9 = (longlong)(int)(unaff_i0 * -0x40);
  FUN_00101c78(lVar9,0x80000000);
  lVar10 = lVar9;
  FUN_00101c80();
  lVar11 = lVar10;
  FUN_00101c88();
  FUN_00101c94();
  uVar5 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + unaff_i1 +
          (ulonglong)uVar1 + lVar4 + uVar5 + (ulonglong)uVar3 + unaff_i2 + lVar6 + lVar9 + lVar10 +
          lVar8 + lVar7 + lVar12 + lVar11 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar5);
  return uVar5 & 0xff;
}

