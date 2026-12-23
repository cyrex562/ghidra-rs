
void __cdecl __write_memory(void *param_1,void *param_2,ulong64 param_3)

{
  sSecInfo *lpflOldProtect;
  uint uVar1;
  void *pvVar2;
  sSecInfo *psVar3;
  BOOL BVar4;
  _IMAGE_SECTION_HEADER *p_Var5;
  uchar *puVar6;
  SIZE_T SVar7;
  longlong lVar8;
  DWORD flNewProtect;
  longlong lVar9;
  _MEMORY_BASIC_INFORMATION local_68;
  
  lVar9 = (longlong)maxSections;
  if (lVar9 < 1) {
    lVar9 = 0;
  }
  else {
    lVar8 = 0;
    do {
      pvVar2 = *(void **)((longlong)&the_secs->sec_start + lVar8);
      if ((pvVar2 <= param_1) &&
         (param_1 < (void *)((longlong)pvVar2 +
                            (ulonglong)
                            *(uint *)(*(longlong *)((longlong)&the_secs->hash + lVar8) + 8))))
      goto LAB_140002b75;
      lVar8 = lVar8 + 0x28;
    } while (lVar9 * 0x28 != lVar8);
  }
  p_Var5 = __mingw_GetSectionForAddress(param_1);
  psVar3 = the_secs;
  if (p_Var5 == (_IMAGE_SECTION_HEADER *)0x0) {
                    /* WARNING: Subroutine does not return */
    __report_error("Address %p has no image-section");
  }
  the_secs[lVar9].hash = p_Var5;
  psVar3[lVar9].old_protect = 0;
  puVar6 = _GetPEImageBase();
  uVar1 = p_Var5->VirtualAddress;
  the_secs[lVar9].sec_start = puVar6 + uVar1;
  SVar7 = VirtualQuery(puVar6 + uVar1,&local_68,0x30);
  psVar3 = the_secs;
  if (SVar7 == 0) {
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualQuery failed for %d bytes at address %p");
  }
  if (local_68.Protect - 1 < (local_68.Protect ^ local_68.Protect - 1)) {
    uVar1 = 0;
    for (; (local_68.Protect & 1) == 0; local_68.Protect = local_68.Protect >> 1 | 0x80000000) {
      uVar1 = uVar1 + 1;
    }
    if (7 < uVar1) goto LAB_140002b3d;
    if ((0xccU >> (uVar1 & 0x1f) & 1) != 0) goto LAB_140002b6e;
    flNewProtect = 4;
    if (uVar1 != 1) goto LAB_140002b3d;
  }
  else {
LAB_140002b3d:
    flNewProtect = 0x40;
  }
  lpflOldProtect = the_secs + lVar9;
  the_secs[lVar9].base_address = local_68.BaseAddress;
  psVar3[lVar9].region_size = local_68.RegionSize;
  BVar4 = VirtualProtect(local_68.BaseAddress,local_68.RegionSize,flNewProtect,
                         &lpflOldProtect->old_protect);
  if (BVar4 == 0) {
    GetLastError();
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualProtect failed with code 0x%x");
  }
LAB_140002b6e:
  maxSections = maxSections + 1;
LAB_140002b75:
  memcpyFast(param_1,param_2,param_3);
  return;
}

