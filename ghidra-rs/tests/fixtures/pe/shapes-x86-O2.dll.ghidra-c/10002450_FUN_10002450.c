
void __fastcall FUN_10002450(undefined4 *param_1,undefined4 *param_2,uint param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  IMAGE_SECTION_HEADER *pIVar5;
  IMAGE_DOS_HEADER *pIVar6;
  SIZE_T SVar7;
  DWORD DVar8;
  BOOL BVar9;
  PDWORD pDVar10;
  _MEMORY_BASIC_INFORMATION local_34;
  undefined4 *local_18;
  PDWORD local_14;
  
  if ((int)DAT_10041108 < 1) {
    pDVar10 = (PDWORD)0x0;
  }
  else {
    piVar4 = (int *)(DAT_1004110c + 0x10);
    local_14 = DAT_10041108;
    pDVar10 = DAT_10041108;
    do {
      if (((undefined4 *)piVar4[-1] <= param_1) &&
         (param_1 < (undefined4 *)(piVar4[-1] + *(int *)(*piVar4 + 8)))) goto LAB_1000256a;
      piVar4 = piVar4 + 5;
      pDVar10 = (PDWORD)((int)pDVar10 + -1);
    } while (pDVar10 != (PDWORD)0x0);
    pDVar10 = DAT_10041108;
  }
  local_18 = param_2;
  pIVar5 = FUN_10035cb0((int)param_1);
  iVar1 = DAT_1004110c;
  if (pIVar5 == (IMAGE_SECTION_HEADER *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_100025c0("Address %p has no image-section",(char)param_1);
  }
  iVar3 = (int)pDVar10 * 0x14;
  *(IMAGE_SECTION_HEADER **)(DAT_1004110c + 0x10 + iVar3) = pIVar5;
  *(undefined4 *)(iVar1 + iVar3) = 0;
  local_14 = pDVar10;
  pIVar6 = FUN_10035db0();
  iVar1 = pIVar5->VirtualAddress;
  *(char **)(DAT_1004110c + 0xc + iVar3) = pIVar6->e_magic + iVar1;
  SVar7 = VirtualQuery(pIVar6->e_magic + iVar1,&local_34,0x1c);
  iVar1 = DAT_1004110c;
  if (SVar7 == 0) {
                    /* WARNING: Subroutine does not return */
    FUN_100025c0("  VirtualQuery failed for %d bytes at address %p",
                 (char)(pIVar5->Misc).PhysicalAddress);
  }
  if (local_34.Protect - 1 < (local_34.Protect ^ local_34.Protect - 1)) {
    uVar2 = 0;
    for (; (local_34.Protect & 1) == 0; local_34.Protect = local_34.Protect >> 1 | 0x80000000) {
      uVar2 = uVar2 + 1;
    }
    if (7 < uVar2) goto LAB_1000252d;
    if ((0xccU >> (uVar2 & 0x1f) & 1) != 0) goto LAB_10002564;
    DVar8 = 4;
    if (uVar2 != 1) goto LAB_1000252d;
  }
  else {
LAB_1000252d:
    DVar8 = 0x40;
  }
  pDVar10 = (PDWORD)(DAT_1004110c + (int)local_14 * 0x14);
  *(PVOID *)(DAT_1004110c + 4 + (int)local_14 * 0x14) = local_34.BaseAddress;
  *(SIZE_T *)(iVar1 + 8 + (int)local_14 * 0x14) = local_34.RegionSize;
  local_14 = pDVar10;
  BVar9 = VirtualProtect(local_34.BaseAddress,local_34.RegionSize,DVar8,pDVar10);
  if (BVar9 == 0) {
    DVar8 = GetLastError();
                    /* WARNING: Subroutine does not return */
    FUN_100025c0("  VirtualProtect failed with code 0x%x",(char)DVar8);
  }
LAB_10002564:
  DAT_10041108 = (PDWORD)((int)DAT_10041108 + 1);
  param_2 = local_18;
LAB_1000256a:
  FUN_10003460(param_1,param_2,param_3);
  return;
}

