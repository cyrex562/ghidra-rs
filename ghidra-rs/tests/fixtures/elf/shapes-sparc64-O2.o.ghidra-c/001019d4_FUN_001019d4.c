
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
/* WARNING: Removing unreachable block (ram,0x001019e8) */
/* WARNING: Removing unreachable block (ram,0x001019dc) */
/* WARNING: Removing unreachable block (ram,0x00101a08) */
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
/* WARNING: Removing unreachable block (ram,0x001019d4) */

ulonglong FUN_001019d4(void)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  undefined8 uVar5;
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
  longlong lVar16;
  undefined8 *unaff_l3;
  uint unaff_i0;
  undefined8 unaff_i1;
  int iVar18;
  double *pdVar17;
  int iVar19;
  longlong unaff_fp;
  undefined4 uVar20;
  double dVar21;
  
  FUN_001019d4();
  FUN_001019dc();
  *(undefined8 *)(unaff_fp + 0x78f) = unaff_i1;
  lVar4 = unaff_fp + 0x7eb;
  FUN_001019e8();
  *(longlong *)(unaff_fp + 0x787) = lVar4;
  lVar16 = (longlong)(int)unaff_i0;
  uVar5 = 4;
  FUN_00101a08(4,1,2,3,lVar16);
  *(undefined8 *)(unaff_fp + 0x77f) = uVar5;
  uVar5 = *unaff_l3;
  FUN_00101a24(uVar5,5,0x19);
  *(undefined8 *)(unaff_fp + 0x777) = uVar5;
  lVar4 = (longlong)(int)(unaff_i0 * 0x14);
  FUN_00101a34();
  *(longlong *)(unaff_fp + 0x767) = lVar4;
  lVar4 = (longlong)((int)unaff_i0 % 3);
  FUN_00101a68(lVar4,6,7);
  *(longlong *)(unaff_fp + 0x75f) = lVar4;
  lVar4 = 0;
  if (-3 < (int)unaff_i0) {
    iVar18 = 0;
    lVar4 = 0;
    iVar19 = 0;
    if (0 < (int)(unaff_i0 + 2)) {
      iVar19 = unaff_i0 + 2;
    }
    do {
      FUN_00101aa8(lVar4,iVar18 * iVar18);
      iVar18 = iVar18 + 1;
    } while (iVar19 + 1 != iVar18);
  }
  lVar6 = lVar16;
  FUN_00101ac8(lVar16,1);
  *(longlong *)(unaff_fp + 0x757) = lVar6;
  lVar7 = 1;
  FUN_00101adc(1,5,lVar16);
  pdVar17 = (double *)*unaff_l3;
  *(uint *)(unaff_fp + 0x7c7) = unaff_i0;
  dVar21 = *pdVar17;
  *(longlong *)(unaff_fp + 0x74f) = lVar7;
  *(double *)(unaff_fp + 0x747) = (double)*(int *)(unaff_fp + 0x7c7);
  FUN_00101b08((double)*(int *)(unaff_fp + 0x7c7) * dVar21);
  uVar5 = *(undefined8 *)(unaff_fp + 0x747);
  FUN_00101b14();
  *(undefined8 *)(unaff_fp + 0x747) = uVar5;
  uVar20 = (undefined4)((ulonglong)uVar5 >> 0x20);
  FUN_00101b30();
  *(undefined4 *)(unaff_fp + 0x743) = uVar20;
  uVar5 = *(undefined8 *)*unaff_l3;
  FUN_00101b68(uVar5,*(undefined8 *)*unaff_l3,*(undefined8 *)*unaff_l3);
  *(undefined8 *)(unaff_fp + 0x737) = uVar5;
  FUN_00101b74(0x3f800000);
  *(int *)(unaff_fp + 0x733) = (int)((ulonglong)uVar5 >> 0x20);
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
  lVar6 = lVar4;
  FUN_00101c04(lVar4);
  FUN_00101c10(lVar4);
  lVar10 = (longlong)(int)(unaff_i0 + 8);
  FUN_00101c1c(lVar10);
  lVar15 = *(longlong *)*unaff_l3;
  lVar4 = lVar15;
  FUN_00101c3c(lVar15,lVar16);
  lVar11 = lVar15;
  FUN_00101c4c(lVar15,lVar16);
  FUN_00101c5c(lVar15,1000);
  lVar12 = (longlong)(int)(unaff_i0 * -0x40);
  FUN_00101c78(lVar12,0x80000000,lVar16);
  lVar13 = lVar12;
  FUN_00101c80();
  lVar14 = lVar13;
  FUN_00101c88();
  FUN_00101c94(lVar16);
  uVar9 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + lVar7 +
          (ulonglong)uVar1 + lVar8 + uVar9 + (ulonglong)uVar3 + lVar6 + lVar10 + lVar12 + lVar13 +
          lVar11 + lVar4 + lVar15 + lVar14 + lVar16 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar9);
  return uVar9 & 0xff;
}

