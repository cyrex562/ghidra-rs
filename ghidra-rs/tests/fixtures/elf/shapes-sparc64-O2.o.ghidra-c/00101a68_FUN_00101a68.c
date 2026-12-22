
/* WARNING: Removing unreachable block (ram,0x00101c94) */
/* WARNING: Removing unreachable block (ram,0x00101c80) */
/* WARNING: Removing unreachable block (ram,0x00101c5c) */
/* WARNING: Removing unreachable block (ram,0x00101c3c) */
/* WARNING: Removing unreachable block (ram,0x00101c10) */
/* WARNING: Removing unreachable block (ram,0x00101bb4) */
/* WARNING: Removing unreachable block (ram,0x00101b74) */
/* WARNING: Removing unreachable block (ram,0x00101b30) */
/* WARNING: Removing unreachable block (ram,0x00101b08) */
/* WARNING: Removing unreachable block (ram,0x00101ac8) */
/* WARNING: Removing unreachable block (ram,0x00101aa8) */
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
/* WARNING: Removing unreachable block (ram,0x00101a68) */

ulonglong FUN_00101a68(undefined8 param_1,undefined8 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  uint unaff_i0;
  int iVar15;
  double *pdVar14;
  longlong lVar16;
  int iVar17;
  longlong unaff_fp;
  undefined4 uVar18;
  undefined8 uVar19;
  double dVar20;
  
  FUN_00101a68(param_1,param_2,7);
  *(undefined8 *)(unaff_fp + 0x75f) = param_1;
  lVar16 = 0;
  if (-3 < (int)unaff_i0) {
    iVar15 = 0;
    lVar16 = 0;
    iVar17 = 0;
    if (0 < (int)(unaff_i0 + 2)) {
      iVar17 = unaff_i0 + 2;
    }
    do {
      FUN_00101aa8(lVar16,iVar15 * iVar15);
      iVar15 = iVar15 + 1;
    } while (iVar17 + 1 != iVar15);
  }
  lVar4 = unaff_l2;
  FUN_00101ac8();
  *(longlong *)(unaff_fp + 0x757) = lVar4;
  lVar5 = 1;
  FUN_00101adc(1,5);
  pdVar14 = (double *)*unaff_l3;
  *(uint *)(unaff_fp + 0x7c7) = unaff_i0;
  dVar20 = *pdVar14;
  *(longlong *)(unaff_fp + 0x74f) = lVar5;
  *(double *)(unaff_fp + 0x747) = (double)*(int *)(unaff_fp + 0x7c7);
  FUN_00101b08((double)*(int *)(unaff_fp + 0x7c7) * dVar20);
  uVar19 = *(undefined8 *)(unaff_fp + 0x747);
  FUN_00101b14();
  *(undefined8 *)(unaff_fp + 0x747) = uVar19;
  uVar18 = (undefined4)((ulonglong)uVar19 >> 0x20);
  FUN_00101b30();
  *(undefined4 *)(unaff_fp + 0x743) = uVar18;
  uVar19 = *(undefined8 *)*unaff_l3;
  FUN_00101b68(uVar19,*(undefined8 *)*unaff_l3,*(undefined8 *)*unaff_l3);
  *(undefined8 *)(unaff_fp + 0x737) = uVar19;
  FUN_00101b74(0x3f800000);
  *(int *)(unaff_fp + 0x733) = (int)((ulonglong)uVar19 >> 0x20);
  lVar6 = 0x11223344;
  FUN_00101b84(0x11223344);
  uVar7 = (ulonglong)unaff_i0 << 0x20 | 2;
  FUN_00101bb4(uVar7,(ulonglong)(unaff_i0 + 1) | 0x500000000);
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
  lVar4 = lVar16;
  FUN_00101c04(lVar16);
  FUN_00101c10(lVar16);
  lVar8 = (longlong)(int)(unaff_i0 + 8);
  FUN_00101c1c(lVar8);
  lVar13 = *(longlong *)*unaff_l3;
  lVar16 = lVar13;
  FUN_00101c3c(lVar13);
  lVar9 = lVar13;
  FUN_00101c4c(lVar13);
  FUN_00101c5c(lVar13,1000);
  lVar10 = (longlong)(int)(unaff_i0 * -0x40);
  FUN_00101c78(lVar10,0x80000000);
  lVar11 = lVar10;
  FUN_00101c80();
  lVar12 = lVar11;
  FUN_00101c88();
  FUN_00101c94();
  uVar7 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + lVar5 +
          (ulonglong)uVar1 + lVar6 + uVar7 + (ulonglong)uVar3 + lVar4 + lVar8 + lVar10 + lVar11 +
          lVar9 + lVar16 + lVar13 + lVar12 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar7);
  return uVar7 & 0xff;
}

