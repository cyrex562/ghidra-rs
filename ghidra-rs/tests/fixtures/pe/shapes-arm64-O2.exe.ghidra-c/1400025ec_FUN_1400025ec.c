
void FUN_1400025ec(undefined8 *param_1,undefined8 *param_2,ulonglong param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined4 *puVar1;
  code *pcVar2;
  BOOL BVar3;
  DWORD DVar4;
  IMAGE_SECTION_HEADER *pIVar5;
  IMAGE_DOS_HEADER *pIVar6;
  SIZE_T SVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  PDWORD lpflOldProtect;
  uint uVar10;
  longlong *plVar11;
  ulonglong uVar12;
  _MEMORY_BASIC_INFORMATION local_80;
  
  uVar12 = (ulonglong)DAT_140030164;
  if ((int)DAT_140030164 < 1) {
    uVar12 = 0;
  }
  else {
    plVar11 = (longlong *)(DAT_140030170 + 0x20);
    uVar8 = uVar12;
    do {
      if (((undefined8 *)plVar11[-1] <= param_1) &&
         (param_1 < (undefined8 *)(plVar11[-1] + (ulonglong)*(uint *)(*plVar11 + 8))))
      goto LAB_140002744;
      uVar8 = uVar8 - 1;
      plVar11 = plVar11 + 5;
    } while (uVar8 != 0);
  }
  uVar8 = param_3;
  pIVar5 = FUN_140024a0c((longlong)param_1);
  if (pIVar5 == (IMAGE_SECTION_HEADER *)0x0) {
    FUN_1400027c8("Address %p has no image-section",param_1,uVar8,param_4,param_5,param_6,param_7,
                  param_8);
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x140002784);
    (*pcVar2)();
  }
  puVar1 = (undefined4 *)(DAT_140030170 + uVar12 * 0x28);
  *(IMAGE_SECTION_HEADER **)(puVar1 + 8) = pIVar5;
  *puVar1 = 0;
  pIVar6 = FUN_140024b64();
  uVar10 = pIVar5->VirtualAddress;
  *(char **)(DAT_140030170 + uVar12 * 0x28 + 0x18) = pIVar6->e_magic + uVar10;
  SVar7 = VirtualQuery(pIVar6->e_magic + uVar10,&local_80,0x30);
  if (SVar7 == 0) {
    FUN_1400027c8("  VirtualQuery failed for %d bytes at address %p",
                  (ulonglong)(pIVar5->Misc).PhysicalAddress,
                  *(undefined8 *)(DAT_140030170 + uVar12 * 0x28 + 0x18),param_4,param_5,param_6,
                  param_7,param_8);
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1400027a8);
    (*pcVar2)();
  }
  if ((local_80.Protect - 1 < (local_80.Protect ^ local_80.Protect - 1)) &&
     (uVar10 = (local_80.Protect & 0xaaaaaaaa) >> 1 | (local_80.Protect & 0x55555555) << 1,
     uVar10 = (uVar10 & 0xcccccccc) >> 2 | (uVar10 & 0x33333333) << 2,
     uVar10 = (uVar10 & 0xf0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f) << 4,
     uVar10 = (uVar10 & 0xff00ff00) >> 8 | (uVar10 & 0xff00ff) << 8,
     uVar10 = (uint)LZCOUNT(uVar10 >> 0x10 | uVar10 << 0x10), uVar10 < 8)) {
    if ((1 << (ulonglong)(uVar10 & 0x1f) & 0xccU) != 0) goto LAB_140002738;
    if (uVar10 != 1) goto LAB_14000270c;
    uVar9 = 4;
  }
  else {
LAB_14000270c:
    uVar9 = 0x40;
  }
  lpflOldProtect = (PDWORD)(DAT_140030170 + uVar12 * 0x28);
  *(PVOID *)(lpflOldProtect + 2) = local_80.BaseAddress;
  *(SIZE_T *)(lpflOldProtect + 4) = local_80.RegionSize;
  BVar3 = VirtualProtect(local_80.BaseAddress,local_80.RegionSize,(DWORD)uVar9,lpflOldProtect);
  if (BVar3 == 0) {
    DVar4 = GetLastError();
    FUN_1400027c8("  VirtualProtect failed with code 0x%x",(ulonglong)DVar4,uVar9,lpflOldProtect,
                  param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x1400027c8);
    (*pcVar2)();
  }
LAB_140002738:
  DAT_140030164 = DAT_140030164 + 1;
LAB_140002744:
  FUN_1400035fc(param_1,param_2,param_3);
  return;
}

