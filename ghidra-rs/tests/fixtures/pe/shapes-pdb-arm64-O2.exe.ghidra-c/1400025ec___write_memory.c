
void __write_memory(void *param_1,void *param_2,ulong64 param_3)

{
  BOOL BVar1;
  _IMAGE_SECTION_HEADER *p_Var2;
  uchar *puVar3;
  SIZE_T SVar4;
  DWORD flNewProtect;
  sSecInfo *psVar5;
  uint uVar6;
  _IMAGE_SECTION_HEADER **pp_Var7;
  ulonglong uVar8;
  ulonglong uVar9;
  _MEMORY_BASIC_INFORMATION local_80;
  
  uVar9 = (ulonglong)(uint)maxSections;
  if (maxSections < 1) {
    uVar9 = 0;
  }
  else {
    pp_Var7 = &the_secs->hash;
    uVar8 = uVar9;
    do {
      if ((pp_Var7[-1] <= param_1) &&
         (param_1 < (uchar *)((longlong)pp_Var7[-1] + (ulonglong)((*pp_Var7)->Misc).PhysicalAddress)
         )) goto LAB_140002744;
      uVar8 = uVar8 - 1;
      pp_Var7 = pp_Var7 + 5;
    } while (uVar8 != 0);
  }
  p_Var2 = __mingw_GetSectionForAddress(param_1);
  if (p_Var2 == (_IMAGE_SECTION_HEADER *)0x0) {
                    /* WARNING: Subroutine does not return */
    __report_error("Address %p has no image-section");
  }
  psVar5 = the_secs + uVar9;
  psVar5->hash = p_Var2;
  psVar5->old_protect = 0;
  puVar3 = _GetPEImageBase();
  uVar6 = p_Var2->VirtualAddress;
  the_secs[uVar9].sec_start = puVar3 + uVar6;
  SVar4 = VirtualQuery(puVar3 + uVar6,&local_80,0x30);
  if (SVar4 == 0) {
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualQuery failed for %d bytes at address %p");
  }
  if ((local_80.Protect - 1 < (local_80.Protect ^ local_80.Protect - 1)) &&
     (uVar6 = (local_80.Protect & 0xaaaaaaaa) >> 1 | (local_80.Protect & 0x55555555) << 1,
     uVar6 = (uVar6 & 0xcccccccc) >> 2 | (uVar6 & 0x33333333) << 2,
     uVar6 = (uVar6 & 0xf0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f) << 4,
     uVar6 = (uVar6 & 0xff00ff00) >> 8 | (uVar6 & 0xff00ff) << 8,
     uVar6 = (uint)LZCOUNT(uVar6 >> 0x10 | uVar6 << 0x10), uVar6 < 8)) {
    if ((1 << (ulonglong)(uVar6 & 0x1f) & 0xccU) != 0) goto LAB_140002738;
    if (uVar6 != 1) goto LAB_14000270c;
    flNewProtect = 4;
  }
  else {
LAB_14000270c:
    flNewProtect = 0x40;
  }
  psVar5 = the_secs + uVar9;
  psVar5->base_address = local_80.BaseAddress;
  psVar5->region_size = local_80.RegionSize;
  BVar1 = VirtualProtect(local_80.BaseAddress,local_80.RegionSize,flNewProtect,&psVar5->old_protect)
  ;
  if (BVar1 == 0) {
    GetLastError();
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualProtect failed with code 0x%x");
  }
LAB_140002738:
  maxSections = maxSections + 1;
LAB_140002744:
  memcpyFast(param_1,param_2,param_3);
  return;
}

