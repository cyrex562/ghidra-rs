
void FUN_140001d60(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3,ulonglong param_4)

{
  uint uVar1;
  longlong lVar2;
  BOOL BVar3;
  DWORD DVar4;
  IMAGE_SECTION_HEADER *pIVar5;
  IMAGE_DOS_HEADER *pIVar6;
  SIZE_T SVar7;
  longlong lVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  PDWORD lpflOldProtect;
  longlong lVar11;
  _MEMORY_BASIC_INFORMATION local_68;
  
  lVar11 = (longlong)DAT_140038124;
  if (lVar11 < 1) {
    lVar11 = 0;
    puVar9 = param_3;
  }
  else {
    lVar8 = 0;
    do {
      puVar9 = *(undefined8 **)(DAT_140038130 + 0x18 + lVar8);
      if (puVar9 <= param_1) {
        param_4 = (ulonglong)*(uint *)(*(longlong *)(DAT_140038130 + 0x20 + lVar8) + 8);
        puVar9 = (undefined8 *)((longlong)puVar9 + param_4);
        if (param_1 < puVar9) goto LAB_140001e95;
      }
      lVar8 = lVar8 + 0x28;
    } while (lVar11 * 0x28 != lVar8);
  }
  pIVar5 = FUN_140028bd0((longlong)param_1);
  lVar8 = DAT_140038130;
  if (pIVar5 == (IMAGE_SECTION_HEADER *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_140001f00("Address %p has no image-section",param_1,puVar9,param_4);
  }
  lVar2 = lVar11 * 0x28;
  *(IMAGE_SECTION_HEADER **)(DAT_140038130 + 0x20 + lVar2) = pIVar5;
  *(undefined4 *)(lVar8 + lVar2) = 0;
  pIVar6 = FUN_140028cf0();
  uVar1 = pIVar5->VirtualAddress;
  *(char **)(DAT_140038130 + 0x18 + lVar2) = pIVar6->e_magic + uVar1;
  SVar7 = VirtualQuery(pIVar6->e_magic + uVar1,&local_68,0x30);
  lVar8 = DAT_140038130;
  if (SVar7 == 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140001f00("  VirtualQuery failed for %d bytes at address %p",
                  (ulonglong)(pIVar5->Misc).PhysicalAddress,
                  *(undefined8 *)(DAT_140038130 + 0x18 + lVar11 * 0x28),param_4);
  }
  if (local_68.Protect - 1 < (local_68.Protect ^ local_68.Protect - 1)) {
    uVar1 = 0;
    for (; (local_68.Protect & 1) == 0; local_68.Protect = local_68.Protect >> 1 | 0x80000000) {
      uVar1 = uVar1 + 1;
    }
    if (7 < uVar1) goto LAB_140001e5d;
    if ((0xccU >> (uVar1 & 0x1f) & 1) != 0) goto LAB_140001e8e;
    uVar10 = 4;
    if (uVar1 != 1) goto LAB_140001e5d;
  }
  else {
LAB_140001e5d:
    uVar10 = 0x40;
  }
  lpflOldProtect = (PDWORD)(DAT_140038130 + lVar11 * 0x28);
  *(PVOID *)(DAT_140038130 + 8 + lVar11 * 0x28) = local_68.BaseAddress;
  *(SIZE_T *)(lVar8 + 0x10 + lVar11 * 0x28) = local_68.RegionSize;
  BVar3 = VirtualProtect(local_68.BaseAddress,local_68.RegionSize,(DWORD)uVar10,lpflOldProtect);
  if (BVar3 == 0) {
    DVar4 = GetLastError();
                    /* WARNING: Subroutine does not return */
    FUN_140001f00("  VirtualProtect failed with code 0x%x",(ulonglong)DVar4,uVar10,lpflOldProtect);
  }
LAB_140001e8e:
  DAT_140038124 = DAT_140038124 + 1;
LAB_140001e95:
  FUN_140003020(param_1,param_2,(ulonglong)param_3);
  return;
}

