
/* WARNING: Removing unreachable block (ram,0x000109c4) */
/* WARNING: Removing unreachable block (ram,0x000109e0) */
/* WARNING: Removing unreachable block (ram,0x00010a10) */
/* WARNING: Removing unreachable block (ram,0x00010a44) */
/* WARNING: Removing unreachable block (ram,0x00010a58) */
/* WARNING: Removing unreachable block (ram,0x00010a90) */
/* WARNING: Removing unreachable block (ram,0x00010acc) */
/* WARNING: Removing unreachable block (ram,0x00010b24) */
/* WARNING: Removing unreachable block (ram,0x00010b6c) */
/* WARNING: Removing unreachable block (ram,0x00010b90) */
/* WARNING: Removing unreachable block (ram,0x00010bbc) */
/* WARNING: Removing unreachable block (ram,0x00010c1c) */
/* WARNING: Removing unreachable block (ram,0x00010c30) */
/* WARNING: Removing unreachable block (ram,0x00010c74) */
/* WARNING: Removing unreachable block (ram,0x00010ca4) */
/* WARNING: Removing unreachable block (ram,0x00010cb4) */
/* WARNING: Removing unreachable block (ram,0x00010d78) */
/* WARNING: Removing unreachable block (ram,0x00010940) */
/* WARNING: Removing unreachable block (ram,0x00010cc0) */
/* WARNING: Removing unreachable block (ram,0x00010cac) */
/* WARNING: Removing unreachable block (ram,0x00010c8c) */
/* WARNING: Removing unreachable block (ram,0x00010c5c) */
/* WARNING: Removing unreachable block (ram,0x00010c28) */
/* WARNING: Removing unreachable block (ram,0x00010bcc) */
/* WARNING: Removing unreachable block (ram,0x00010bb0) */
/* WARNING: Removing unreachable block (ram,0x00010b80) */
/* WARNING: Removing unreachable block (ram,0x00010b38) */
/* WARNING: Removing unreachable block (ram,0x00010b04) */
/* WARNING: Removing unreachable block (ram,0x00010a9c) */
/* WARNING: Removing unreachable block (ram,0x00010a74) */
/* WARNING: Removing unreachable block (ram,0x00010a4c) */
/* WARNING: Removing unreachable block (ram,0x00010a28) */
/* WARNING: Removing unreachable block (ram,0x000109e8) */
/* WARNING: Removing unreachable block (ram,0x000109d8) */
/* WARNING: Removing unreachable block (ram,0x000109b8) */
/* WARNING: Heritage AFTER dead removal. Example location: o1 : 0x00010a74 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint main(void)

{
  double *pdVar1;
  uint uVar2;
  int iVar3;
  undefined8 in_o0_1;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  float fVar13;
  undefined4 uVar14;
  float fVar15;
  undefined4 extraout_fs1;
  double dVar16;
  undefined4 extraout_fs1_00;
  undefined4 extraout_fs1_01;
  uint local_4c [2];
  undefined1 auStack_44 [32];
  undefined4 local_24;
  int local_20;
  int local_1c;
  int local_18;
  int local_14;
  undefined4 local_10;
  int local_c;
  uint local_8;
  undefined4 local_4;
  
  pdVar1 = main;
  uVar2 = (uint)((ulonglong)in_o0_1 >> 0x20);
  iVar4 = (int)in_o0_1;
  local_14 = *(int *)((int)main + 0xc);
  local_4 = 2;
  local_18 = *(int *)(main + 1);
  local_1c = *(int *)((int)main + 4);
  local_10 = 5;
  local_20 = *(int *)main;
  local_c = uVar2 + 1;
  local_24 = 0xa0030000;
  local_4c[1] = 2;
  local_4c[0] = uVar2;
  local_8 = uVar2;
  FUN_000109b8(local_4c);
  FUN_000109c4(pdVar1);
  FUN_000109d8(&local_20);
  FUN_000109e0(&local_20);
  uVar11 = FUN_000109e8();
  if (1 < (int)uVar2) {
    FUN_00010a10(*(undefined4 *)(iVar4 + 4));
    return uVar2;
  }
  FUN_00010a10(main);
  FUN_00010a28(main);
  FUN_00010a44(auStack_44);
  FUN_00010a4c(auStack_44);
  FUN_00010a58(&local_24);
  FUN_00010a74(4,iVar4,2,3,uVar2);
  FUN_00010a90(main,iVar4,0x19);
  FUN_00010a9c(uVar2 * 0x14);
  FUN_00010acc((int)uVar2 % 3,iVar4,7);
  uVar9 = 0;
  if (-3 < (int)uVar2) {
    iVar7 = 0;
    iVar10 = 0;
    if (0 < (int)(uVar2 + 2)) {
      iVar10 = uVar2 + 2;
    }
    uVar9 = 0;
    do {
      FUN_00010b04(uVar9);
      iVar7 = iVar7 + 1;
      uVar9 = uVar2;
    } while (iVar10 + 1 != iVar7);
  }
  FUN_00010b24(uVar2);
  FUN_00010b38(1,iVar4,uVar2);
  dVar16 = (double)(int)uVar2;
  iVar7 = (int)((ulonglong)(dVar16 * *main) >> 0x20);
  FUN_00010b6c(iVar7);
  iVar5 = SUB84(dVar16,0);
  iVar3 = (int)((ulonglong)dVar16 >> 0x20);
  uVar12 = FUN_00010b80(iVar3);
  fVar13 = (float)FUN_00010b90(0x3fc00000);
  uVar14 = FUN_00010bb0(0x3ff00000,iVar5,0x40140000,0,0x3fd00000,0);
  fVar15 = (float)FUN_00010bbc(0x3f800000);
  FUN_00010bcc(0x11223344);
  FUN_00010c1c(uVar9);
  FUN_00010c28(uVar9);
  FUN_00010c30(uVar2 + 8);
  uVar6 = (undefined4)((ulonglong)*main >> 0x20);
  FUN_00010c5c(uVar6,iVar5,(int)uVar2 >> 0x1f,uVar2);
  FUN_00010c74(uVar6,iVar5,(int)uVar2 >> 0x1f,uVar2);
  FUN_00010c8c(uVar6,iVar5,0,1000);
  FUN_00010ca4(uVar2 * -0x40,iVar5,uVar2);
  FUN_00010cac();
  iVar4 = iVar3;
  FUN_00010cb4();
  iVar10 = iVar3;
  FUN_00010cc0(uVar2);
  iVar8 = *(int *)main;
  FUN_00010d78(main);
  return (int)((ulonglong)(longlong)(double)CONCAT44(uVar11,extraout_fs1) >> 0x20) + uVar2 * 0xd +
         iVar7 + (int)fVar15 + iVar3 * 5 +
         (int)((ulonglong)
               (longlong)
               ((double)CONCAT44(uVar12,extraout_fs1_00) +
               (double)CONCAT44(uVar14,extraout_fs1_01) + (double)fVar13) >> 0x20) + iVar4 +
         iVar5 * 3 + iVar10 + iVar8 & 0xff;
}

