
void __cdecl __write_memory(void *param_1,void *param_2,uint param_3)

{
  sSecInfo *psVar1;
  ulong uVar2;
  uint uVar3;
  _IMAGE_SECTION_HEADER **pp_Var4;
  _IMAGE_SECTION_HEADER *p_Var5;
  uchar *puVar6;
  SIZE_T SVar7;
  DWORD flNewProtect;
  BOOL BVar8;
  uchar *in_ECX;
  int iVar9;
  uchar *in_EDX;
  sSecInfo *psVar10;
  _MEMORY_BASIC_INFORMATION local_34;
  uchar *local_18;
  sSecInfo *local_14;
  
  local_18 = in_EDX;
  if (maxSections < 1) {
    psVar10 = (sSecInfo *)0x0;
  }
  else {
    pp_Var4 = &the_secs->hash;
    local_14 = (sSecInfo *)maxSections;
    iVar9 = maxSections;
    do {
      if ((pp_Var4[-1] <= in_ECX) &&
         (in_ECX < (uchar *)((int)pp_Var4[-1] + ((*pp_Var4)->Misc).PhysicalAddress)))
      goto LAB_0040283a;
      pp_Var4 = pp_Var4 + 5;
      iVar9 = iVar9 + -1;
    } while (iVar9 != 0);
    psVar10 = (sSecInfo *)maxSections;
  }
  p_Var5 = __mingw_GetSectionForAddress(in_ECX);
  psVar1 = the_secs;
  if (p_Var5 == (_IMAGE_SECTION_HEADER *)0x0) {
                    /* WARNING: Subroutine does not return */
    __report_error("Address %p has no image-section");
  }
  the_secs[(int)psVar10].hash = p_Var5;
  psVar1[(int)psVar10].old_protect = 0;
  local_14 = psVar10;
  puVar6 = _GetPEImageBase();
  uVar2 = p_Var5->VirtualAddress;
  the_secs[(int)psVar10].sec_start = puVar6 + uVar2;
  SVar7 = VirtualQuery(puVar6 + uVar2,&local_34,0x1c);
  psVar10 = the_secs;
  if (SVar7 == 0) {
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualQuery failed for %d bytes at address %p");
  }
  if (local_34.Protect - 1 < (local_34.Protect ^ local_34.Protect - 1)) {
    uVar3 = 0;
    for (; (local_34.Protect & 1) == 0; local_34.Protect = local_34.Protect >> 1 | 0x80000000) {
      uVar3 = uVar3 + 1;
    }
    if (7 < uVar3) goto LAB_004027fd;
    if ((0xccU >> (uVar3 & 0x1f) & 1) != 0) goto LAB_00402834;
    flNewProtect = 4;
    if (uVar3 != 1) goto LAB_004027fd;
  }
  else {
LAB_004027fd:
    flNewProtect = 0x40;
  }
  psVar1 = the_secs + (int)local_14;
  the_secs[(int)local_14].base_address = local_34.BaseAddress;
  psVar10[(int)local_14].region_size = local_34.RegionSize;
  local_14 = psVar1;
  BVar8 = VirtualProtect(local_34.BaseAddress,local_34.RegionSize,flNewProtect,&psVar1->old_protect)
  ;
  if (BVar8 == 0) {
    GetLastError();
                    /* WARNING: Subroutine does not return */
    __report_error("  VirtualProtect failed with code 0x%x");
  }
LAB_00402834:
  maxSections = maxSections + 1;
LAB_0040283a:
  memcpyFast(in_ECX,local_18,(uint)param_1);
  return;
}

