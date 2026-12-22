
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
/* WARNING: Removing unreachable block (ram,0x00101908) */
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
/* WARNING: Removing unreachable block (ram,0x00101954) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong main(double param_1,longlong param_2,longlong param_3)

{
  uint uVar1;
  double *pdVar2;
  undefined4 *puVar3;
  ulonglong uVar4;
  double *pdVar5;
  double *pdVar6;
  undefined1 *puVar7;
  undefined4 *puVar8;
  longlong lVar9;
  double *pdVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  longlong lVar14;
  longlong lVar15;
  longlong lVar16;
  longlong lVar17;
  longlong lVar18;
  double dVar19;
  double dVar20;
  longlong lVar21;
  longlong lVar22;
  double dVar23;
  longlong lVar24;
  int iVar25;
  int iVar26;
  longlong lVar27;
  int iVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined1 auStackX_7cb [32];
  undefined4 auStackX_7eb [3];
  double local_res7f7;
  
  local_res7f7 = main[1];
  auStackX_7eb._4_8_ = *main;
  auStackX_7eb[0] = 0xa0030000;
  pdVar2 = main;
  FUN_00101954();
  puVar3 = auStackX_7eb + 1;
  FUN_00101968(puVar3,param_2);
  FUN_00101970();
  FUN_00101978();
  iVar25 = (int)param_2;
  if (1 < iVar25) {
    uVar4 = *(ulonglong *)(param_3 + 8);
    FUN_001019a0(uVar4);
    return uVar4;
  }
  pdVar5 = main;
  FUN_001019a0();
  pdVar6 = main;
  FUN_001019b8(main,0x73);
  puVar7 = auStackX_7cb;
  FUN_001019d4(puVar7,main);
  FUN_001019dc();
  puVar8 = auStackX_7eb;
  FUN_001019e8();
  lVar24 = (longlong)iVar25;
  lVar9 = 4;
  FUN_00101a08(4,1,2,3,lVar24);
  pdVar10 = main;
  FUN_00101a24(main,5,0x19);
  lVar11 = (longlong)(iVar25 * 0x14);
  FUN_00101a34();
  lVar12 = (longlong)(iVar25 % 3);
  FUN_00101a68(lVar12,6,7);
  lVar27 = 0;
  if (-3 < iVar25) {
    iVar26 = 0;
    lVar27 = 0;
    iVar28 = 0;
    if (0 < iVar25 + 2) {
      iVar28 = iVar25 + 2;
    }
    do {
      FUN_00101aa8(lVar27,iVar26 * iVar26);
      iVar26 = iVar26 + 1;
    } while (iVar28 + 1 != iVar26);
  }
  lVar13 = lVar24;
  FUN_00101ac8(lVar24,1);
  lVar14 = 1;
  FUN_00101adc(1,5,lVar24);
  dVar30 = (double)iVar25;
  lVar15 = lVar14;
  FUN_00101b08(dVar30 * *main);
  FUN_00101b14();
  fVar29 = (float)((ulonglong)dVar30 >> 0x20);
  FUN_00101b30();
  dVar31 = *main;
  FUN_00101b68(dVar31,*main,*main);
  dVar32 = dVar31;
  FUN_00101b74(0x3f800000);
  lVar16 = 0x11223344;
  FUN_00101b84(0x11223344);
  uVar4 = param_2 << 0x20 | 2;
  FUN_00101bb4(uVar4,param_2 + 1U & 0xffffffff | 0x500000000);
  lVar17 = lVar27;
  FUN_00101c04(lVar27);
  FUN_00101c10(lVar27);
  lVar18 = (longlong)(iVar25 + 8);
  FUN_00101c1c(lVar18);
  dVar23 = *main;
  dVar19 = dVar23;
  FUN_00101c3c(dVar23,lVar24);
  dVar20 = dVar23;
  FUN_00101c4c(dVar23,lVar24);
  FUN_00101c5c(dVar23,1000);
  lVar21 = (longlong)(iVar25 * -0x40);
  FUN_00101c78(lVar21,0x80000000,lVar24);
  lVar27 = lVar21;
  FUN_00101c80();
  lVar22 = lVar27;
  FUN_00101c88();
  FUN_00101c94(lVar24);
  uVar1 = *(uint *)main;
  FUN_00101d4c(main,(longlong)
                    (int)(puVar7 + (longlong)puVar3 + (longlong)pdVar2 +
                                   ((ulonglong)(longlong)param_1 >> 0x20) + (longlong)pdVar5 +
                                   (longlong)pdVar6 + (longlong)puVar8 + lVar9 + (longlong)pdVar10 +
                         (ulonglong)uVar1 +
                         lVar24 + lVar22 + (longlong)dVar20 + (longlong)dVar19 + (longlong)dVar23 +
                                           lVar27 + lVar21 + lVar18 + lVar17 + ((ulonglong)
                                                                                (longlong)
                                                                                (dVar30 + dVar31 + (
                                                  double)fVar29) >> 0x20) +
                                                  uVar4 + lVar16 + (ulonglong)
                                                                   (uint)(int)(float)((ulonglong)
                                                                                      dVar32 >> 0x20
                                                                                     ) +
                                                                   lVar15 + lVar14 + lVar13 + lVar12
                                                                                              + 
                                                  lVar11));
  return (ulonglong)
         (puVar7 + (longlong)puVar3 + (longlong)pdVar2 + ((ulonglong)(longlong)param_1 >> 0x20) +
                   (longlong)pdVar5 + (longlong)pdVar6 + (longlong)puVar8 + lVar9 +
          (longlong)pdVar10 +
         (ulonglong)uVar1 +
         lVar24 + lVar22 + (longlong)dVar20 + (longlong)dVar19 + (longlong)dVar23 +
                           lVar27 + lVar21 + lVar18 + lVar17 + ((ulonglong)
                                                                (longlong)
                                                                (dVar30 + dVar31 + (double)fVar29)
                                                               >> 0x20) +
                                                               uVar4 + lVar16 + (ulonglong)
                                                                                (uint)(int)(float)((
                                                  ulonglong)dVar32 >> 0x20) +
                                                  lVar15 + lVar14 + lVar13 + lVar12 + lVar11) & 0xff
  ;
}

