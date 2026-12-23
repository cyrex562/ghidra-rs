
void FUN_10001fd0(undefined8 *param_1,undefined8 *param_2,uint param_3)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  int *piVar5;
  IMAGE_SECTION_HEADER *pIVar6;
  LPCVOID lpAddress;
  SIZE_T SVar7;
  uint uVar8;
  BOOL BVar9;
  FILE *_File;
  undefined4 uVar10;
  int iVar11;
  undefined4 extraout_r2;
  DWORD DVar12;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  undefined4 extraout_r3_00;
  PDWORD lpflOldProtect;
  undefined4 extraout_r3_01;
  undefined4 extraout_r3_02;
  int iVar13;
  IMAGE_SECTION_HEADER *unaff_r7;
  undefined8 uVar14;
  undefined4 auStack_4c [3];
  _MEMORY_BASIC_INFORMATION local_40;
  
  if (DAT_100360d8 < 1) {
    iVar13 = 0;
  }
  else {
    piVar5 = (int *)(DAT_100360dc + 0x10);
    iVar11 = DAT_100360d8;
    do {
      if (((undefined8 *)piVar5[-1] <= param_1) &&
         (param_1 < (undefined8 *)(piVar5[-1] + *(int *)(*piVar5 + 8)))) goto LAB_100020ae;
      piVar5 = piVar5 + 5;
      iVar11 = iVar11 + -1;
      iVar13 = DAT_100360d8;
    } while (iVar11 != 0);
  }
  pIVar6 = FUN_1002ba98((int)param_1);
  iVar11 = DAT_100360dc;
  if (pIVar6 == (IMAGE_SECTION_HEADER *)0x0) {
    FUN_100020fc("Address %p has no image-section",param_1,extraout_r2,extraout_r3);
    uVar10 = extraout_r3_01;
    iVar11 = iVar13;
  }
  else {
    *(undefined4 *)(DAT_100360dc + iVar13 * 0x14) = 0;
    *(IMAGE_SECTION_HEADER **)(iVar11 + iVar13 * 0x14 + 0x10) = pIVar6;
    iVar11 = FUN_1002bb94();
    lpAddress = (LPCVOID)(iVar11 + pIVar6->VirtualAddress);
    *(LPCVOID *)(DAT_100360dc + iVar13 * 0x14 + 0xc) = lpAddress;
    SVar7 = VirtualQuery(lpAddress,&local_40,0x1c);
    uVar10 = extraout_r3_00;
    iVar11 = iVar13 * 5;
    unaff_r7 = pIVar6;
    if (SVar7 != 0) {
      if (local_40.Protect - 1 < (local_40.Protect ^ local_40.Protect - 1)) {
        bVar2 = (byte)local_40.Protect;
        bVar3 = (byte)(local_40.Protect >> 8);
        bVar4 = (byte)(local_40.Protect >> 0x10);
        bVar1 = (byte)(local_40.Protect >> 0x18);
        uVar8 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                         << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                      bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                        0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                                bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                              bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                            bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                        (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                         << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                      bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                        | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                           bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                         bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                       bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
        if (7 < uVar8) goto LAB_10002086;
        if ((1 << uVar8 & 0xccU) != 0) goto LAB_100020a4;
        if (uVar8 != 1) goto LAB_10002086;
        DVar12 = 4;
      }
      else {
LAB_10002086:
        DVar12 = 0x40;
      }
      lpflOldProtect = (PDWORD)(DAT_100360dc + iVar13 * 0x14);
      lpflOldProtect[1] = (DWORD)local_40.BaseAddress;
      lpflOldProtect[2] = local_40.RegionSize;
      BVar9 = VirtualProtect(local_40.BaseAddress,local_40.RegionSize,DVar12,lpflOldProtect);
      if (BVar9 != 0) {
LAB_100020a4:
        DAT_100360d8 = DAT_100360d8 + 1;
LAB_100020ae:
        FUN_10002c0c(param_1,param_2,param_3);
        return;
      }
      goto LAB_100020e2;
    }
  }
  FUN_100020fc("  VirtualQuery failed for %d bytes at address %p",(unaff_r7->Misc).PhysicalAddress,
               *(undefined4 *)(DAT_100360dc + iVar11 * 4 + 0xc),uVar10);
LAB_100020e2:
  DVar12 = GetLastError();
  uVar14 = FUN_100020fc("  VirtualProtect failed with code 0x%x",DVar12,extraout_r2_00,
                        extraout_r3_02);
  auStack_4c[0] = (undefined4)((ulonglong)uVar14 >> 0x20);
  _File = (FILE *)__acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,_File);
  uVar10 = __acrt_iob_func(2);
  FUN_1002bcd0(uVar10,(int)uVar14,auStack_4c);
                    /* WARNING: Subroutine does not return */
  abort();
}

