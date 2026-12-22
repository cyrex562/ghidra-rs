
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
/* WARNING: Removing unreachable block (ram,0x001019d4) */
/* WARNING: Removing unreachable block (ram,0x001019a0) */
/* WARNING: Removing unreachable block (ram,0x00101970) */
/* WARNING: Removing unreachable block (ram,0x00101968) */
/* WARNING: Removing unreachable block (ram,0x00101978) */
/* WARNING: Removing unreachable block (ram,0x001019b8) */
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
/* WARNING: Removing unreachable block (ram,0x00101954) */

ulonglong FUN_00101954(undefined8 param_1,undefined8 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  longlong lVar14;
  longlong lVar15;
  undefined8 *unaff_l3;
  uint unaff_i0;
  longlong unaff_i1;
  int iVar17;
  double *pdVar16;
  undefined4 unaff_i2;
  longlong lVar18;
  int iVar19;
  longlong unaff_fp;
  undefined4 uVar20;
  double dVar21;
  
  *(undefined4 *)(unaff_fp + 0x7eb) = unaff_i2;
  FUN_00101954();
  *(undefined8 *)(unaff_fp + 0x7af) = param_2;
  lVar18 = unaff_fp + 0x7ef;
  FUN_00101968(lVar18);
  FUN_00101970();
  *(longlong *)(unaff_fp + 0x7a7) = lVar18;
  FUN_00101978();
  *(undefined8 *)(unaff_fp + 0x76f) = param_1;
  if (1 < (int)unaff_i0) {
    uVar4 = *(ulonglong *)(unaff_i1 + 8);
    FUN_001019a0(uVar4);
    return uVar4;
  }
  uVar5 = *unaff_l3;
  FUN_001019a0();
  *(undefined8 *)(unaff_fp + 0x79f) = uVar5;
  uVar5 = *unaff_l3;
  FUN_001019b8(uVar5,0x73);
  *(undefined8 *)(unaff_fp + 0x797) = uVar5;
  lVar18 = unaff_fp + 0x7cb;
  FUN_001019d4(lVar18,*unaff_l3);
  FUN_001019dc();
  *(longlong *)(unaff_fp + 0x78f) = lVar18;
  lVar18 = unaff_fp + 0x7eb;
  FUN_001019e8();
  *(longlong *)(unaff_fp + 0x787) = lVar18;
  lVar15 = (longlong)(int)unaff_i0;
  uVar5 = 4;
  FUN_00101a08(4,1,2,3,lVar15);
  *(undefined8 *)(unaff_fp + 0x77f) = uVar5;
  uVar5 = *unaff_l3;
  FUN_00101a24(uVar5,5,0x19);
  *(undefined8 *)(unaff_fp + 0x777) = uVar5;
  lVar18 = (longlong)(int)(unaff_i0 * 0x14);
  FUN_00101a34();
  *(longlong *)(unaff_fp + 0x767) = lVar18;
  lVar18 = (longlong)((int)unaff_i0 % 3);
  FUN_00101a68(lVar18,6,7);
  *(longlong *)(unaff_fp + 0x75f) = lVar18;
  lVar18 = 0;
  if (-3 < (int)unaff_i0) {
    iVar17 = 0;
    lVar18 = 0;
    iVar19 = 0;
    if (0 < (int)(unaff_i0 + 2)) {
      iVar19 = unaff_i0 + 2;
    }
    do {
      FUN_00101aa8(lVar18,iVar17 * iVar17);
      iVar17 = iVar17 + 1;
    } while (iVar19 + 1 != iVar17);
  }
  lVar6 = lVar15;
  FUN_00101ac8(lVar15,1);
  *(longlong *)(unaff_fp + 0x757) = lVar6;
  lVar7 = 1;
  FUN_00101adc(1,5,lVar15);
  pdVar16 = (double *)*unaff_l3;
  *(uint *)(unaff_fp + 0x7c7) = unaff_i0;
  dVar21 = *pdVar16;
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
  uVar4 = (ulonglong)unaff_i0 << 0x20 | 2;
  FUN_00101bb4(uVar4,(ulonglong)(unaff_i0 + 1) | 0x500000000);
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
  lVar6 = lVar18;
  FUN_00101c04(lVar18);
  FUN_00101c10(lVar18);
  lVar9 = (longlong)(int)(unaff_i0 + 8);
  FUN_00101c1c(lVar9);
  lVar14 = *(longlong *)*unaff_l3;
  lVar18 = lVar14;
  FUN_00101c3c(lVar14,lVar15);
  lVar10 = lVar14;
  FUN_00101c4c(lVar14,lVar15);
  FUN_00101c5c(lVar14,1000);
  lVar11 = (longlong)(int)(unaff_i0 * -0x40);
  FUN_00101c78(lVar11,0x80000000,lVar15);
  lVar12 = lVar11;
  FUN_00101c80();
  lVar13 = lVar12;
  FUN_00101c88();
  FUN_00101c94(lVar15);
  uVar4 = *(longlong *)(unaff_fp + 0x7a7) + *(longlong *)(unaff_fp + 0x7af) + (ulonglong)uVar2 +
          *(longlong *)(unaff_fp + 0x79f) + *(longlong *)(unaff_fp + 0x797) +
          *(longlong *)(unaff_fp + 0x78f) + *(longlong *)(unaff_fp + 0x787) +
          *(longlong *)(unaff_fp + 0x77f) + *(longlong *)(unaff_fp + 0x777) +
          *(longlong *)(unaff_fp + 0x767) + *(longlong *)(unaff_fp + 0x75f) +
          *(longlong *)(unaff_fp + 0x757) + *(longlong *)(unaff_fp + 0x74f) + lVar7 +
          (ulonglong)uVar1 + lVar8 + uVar4 + (ulonglong)uVar3 + lVar6 + lVar9 + lVar11 + lVar12 +
          lVar10 + lVar18 + lVar14 + lVar13 + lVar15 + (ulonglong)*(uint *)*unaff_l3;
  FUN_00101d4c(*unaff_l3,(longlong)(int)uVar4);
  return uVar4 & 0xff;
}

