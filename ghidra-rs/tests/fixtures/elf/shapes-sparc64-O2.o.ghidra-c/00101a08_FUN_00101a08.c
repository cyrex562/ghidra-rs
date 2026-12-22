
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
/* WARNING: Removing unreachable block (ram,0x00101a68) */
/* WARNING: Removing unreachable block (ram,0x00101a24) */
/* WARNING: Removing unreachable block (ram,0x00101a34) */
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
/* WARNING: Removing unreachable block (ram,0x00101a08) */

ulonglong FUN_00101a08(undefined8 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  longlong lVar14;
  longlong lVar15;
  longlong unaff_l2;
  undefined8 *unaff_l3;
  uint unaff_i0;
  int iVar17;
  double *pdVar16;
  int iVar18;
  longlong unaff_fp;
  undefined4 uVar19;
  double dVar20;
  
  FUN_00101a08();
  *(undefined8 *)(unaff_fp + 0x77f) = param_1;
  uVar4 = *unaff_l3;
  FUN_00101a24(uVar4,5,0x19);
  *(undefined8 *)(unaff_fp + 0x777) = uVar4;
  lVar5 = (longlong)((int)unaff_l2 * 0x14);
  FUN_00101a34();
  *(longlong *)(unaff_fp + 0x767) = lVar5;
  iVar18 = (int)((ulonglong)(unaff_l2 * 0x55555556) >> 0x20);
  lVar5 = (longlong)(int)(unaff_i0 + (iVar18 - (iVar18 >> 0x1f)) * -3);
  FUN_00101a68(lVar5,6,7);
  *(longlong *)(unaff_fp + 0x75f) = lVar5;
  lVar5 = 0;
  if (-3 < (int)unaff_i0) {
    iVar17 = 0;
    lVar5 = 0;
    iVar18 = 0;
    if (0 < (int)(unaff_i0 + 2)) {
      iVar18 = unaff_i0 + 2;
    }
    do {
      FUN_00101aa8(lVar5,iVar17 * iVar17);
      iVar17 = iVar17 + 1;
    } while (iVar18 + 1 != iVar17);
  }
  lVar6 = unaff_l2;
  FUN_00101ac8();
  *(longlong *)(unaff_fp + 0x757) = lVar6;
  lVar7 = 1;
  FUN_00101adc(1,5);
  pdVar16 = (double *)*unaff_l3;
  *(uint *)(unaff_fp + 0x7c7) = unaff_i0;
  dVar20 = *pdVar16;
  *(longlong *)(unaff_fp + 0x74f) = lVar7;
  *(double *)(unaff_fp + 0x747) = (double)*(int *)(unaff_fp + 0x7c7);
  FUN_00101b08((double)*(int *)(unaff_fp + 0x7c7) * dVar20);
  uVar4 = *(undefined8 *)(unaff_fp + 0x747);
  FUN_00101b14();
  *(undefined8 *)(unaff_fp + 0x747) = uVar4;
  uVar19 = (undefined4)((ulonglong)uVar4 >> 0x20);
  FUN_00101b30();
  *(undefined4 *)(unaff_fp + 0x743) = uVar19;
  uVar4 = *(undefined8 *)*unaff_l3;
  FUN_00101b68(uVar4,*(undefined8 *)*unaff_l3,*(undefined8 *)*unaff_l3);
  *(undefined8 *)(unaff_fp + 0x737) = uVar4;
  FUN_00101b74(0x3f800000);
  *(int *)(unaff_fp + 0x733) = (int)((ulonglong)uVar4 >> 0x20);
  lVar8 = 0x11223344;
  FUN_00101b84(0x11223344);
  uVar9 = (ulonglong)unaff_i0 << 0x20 | 2;
  FUN_00101bb4(uVar9,(ulonglong)(unaff_i0 + 1) | 0x500000000);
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
  lVar6 = lVar5;
  FUN_00101c04(lVar5);
  FUN_00101c10(lVar5);
  lVar10 = (longlong)(int)(unaff_i0 + 8);
  FUN_00101c1c(lVar10);
  lVar15 = *(longlong *)*unaff_l3;
  lVar5 = lVar15;
  FUN_00101c3c(lVar15);
  lVar11 = lVar15;
  FUN_00101c4c(lVar15);
  FUN_00101c5c(lVar15,1000);
  lVar12 = (longlong)(int)(unaff_i0 * -0x40);
  FUN_00101c78(lVar12,0x80000000);
  lVar13 = lVar12;
  FUN_00101c80();
  lVar14 = lVar13;
  FUN_00101c88();
  FUN_00101c94();
  uVar9 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + lVar7 +
          (ulonglong)uVar1 + lVar8 + uVar9 + (ulonglong)uVar3 + lVar6 + lVar10 + lVar12 + lVar13 +
          lVar11 + lVar5 + lVar15 + lVar14 + unaff_l2 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar9);
  return uVar9 & 0xff;
}

