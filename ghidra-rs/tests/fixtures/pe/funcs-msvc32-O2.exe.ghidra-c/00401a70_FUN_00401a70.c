
/* WARNING: Removing unreachable block (ram,0x00401bd6) */
/* WARNING: Removing unreachable block (ram,0x00401ba7) */
/* WARNING: Removing unreachable block (ram,0x00401b62) */
/* WARNING: Removing unreachable block (ram,0x00401ae1) */
/* WARNING: Removing unreachable block (ram,0x00401aa2) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_00401a70(void)

{
  int *piVar1;
  uint *puVar2;
  int *piVar3;
  int iVar4;
  undefined8 uVar5;
  uint uVar6;
  BOOL BVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint in_XCR0;
  uint local_20;
  uint local_1c;
  uint local_10;
  
  DAT_00403088 = DAT_00403088 | 1;
  DAT_004030dc = 0;
  BVar7 = IsProcessorFeaturePresent(10);
  if (BVar7 == 0) {
    return 0;
  }
  piVar1 = (int *)cpuid_basic_info(0);
  puVar2 = (uint *)cpuid_Version_info(1);
  if (((piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e) && piVar1[1] == 0x756e6547) &&
     (((((uVar8 = *puVar2 & 0xfff3ff0, uVar8 == 0x106c0 || (uVar8 == 0x20660)) || (uVar8 == 0x20670)
        ) || ((uVar8 == 0x30650 || (uVar8 == 0x30660)))) || (uVar8 == 0x30670)))) {
    DAT_004030e0 = DAT_004030e0 | 1;
  }
  uVar10 = 0;
  local_1c = 0;
  local_10 = 0;
  local_20 = 0;
  uVar8 = 0;
  if (6 < *piVar1) {
    piVar3 = (int *)cpuid_Extended_Feature_Enumeration_info(7);
    uVar10 = piVar3[1];
    local_1c = piVar3[2];
    if ((uVar10 & 0x200) != 0) {
      DAT_004030e0 = DAT_004030e0 | 2;
    }
    if (0 < *piVar3) {
      iVar4 = cpuid_Extended_Feature_Enumeration_info(7);
      local_10 = *(uint *)(iVar4 + 8);
    }
    uVar8 = local_10;
    if (0x23 < *piVar1) {
      iVar4 = cpuid(0x24);
      local_20 = *(uint *)(iVar4 + 4);
    }
  }
  if ((puVar2[3] & 0x100000) == 0) {
    DAT_00403088 = DAT_00403088 | 2;
    DAT_00403090 = DAT_00403090 & 0xfffffffe;
    DAT_004030dc = 1;
    return 0;
  }
  uVar9 = DAT_00403090 & 0xffffffee;
  if ((puVar2[3] & 0x18000000) != 0x18000000) {
    DAT_00403088 = DAT_00403088 | 6;
    DAT_00403090 = uVar9;
    DAT_004030dc = 2;
    return 0;
  }
  uVar5 = xinuse(0);
  in_XCR0 = in_XCR0 & (uint)uVar5;
  if ((in_XCR0 & 6) != 6) {
    DAT_00403088 = DAT_00403088 | 6;
    DAT_00403090 = uVar9;
    DAT_004030dc = 2;
    return 0;
  }
  DAT_004030dc = 3;
  uVar6 = DAT_00403088 | 0xe;
  if ((uVar10 & 0x20) != 0) {
    DAT_004030dc = 5;
    uVar9 = DAT_00403088 | 0x2e;
    uVar6 = DAT_00403090 & 0xffffffec;
    if ((uVar10 & 0xd0030000) != 0xd0030000) goto LAB_00401d22;
    uVar6 = DAT_00403088 | 0x2e;
    uVar9 = DAT_00403090 & 0xffffffec;
    if ((in_XCR0 & 0xe0) == 0xe0) {
      DAT_00403088 = DAT_00403088 | 0x6e;
      DAT_004030dc = 6;
      uVar9 = DAT_00403088;
      uVar6 = DAT_00403090 & 0xffffffc8;
      goto LAB_00401d22;
    }
  }
  DAT_00403090 = uVar9;
  DAT_00403088 = uVar6;
  uVar9 = DAT_00403088;
  uVar6 = DAT_00403090;
LAB_00401d22:
  DAT_00403090 = uVar6;
  DAT_00403088 = uVar9;
  if ((local_1c & 0x800000) != 0) {
    DAT_00403090 = DAT_00403090 & 0xfeffffff;
  }
  uVar10 = DAT_00403090;
  if (((uVar8 & 0x80000) != 0) && ((in_XCR0 & 0xe0) == 0xe0)) {
    _DAT_004030e4 = local_20 & 0xff;
    uVar10 = DAT_00403090 & 0xfeffffd0;
    if (1 < _DAT_004030e4) {
      uVar10 = DAT_00403090 & 0xfeffff90;
    }
  }
  DAT_00403090 = uVar10;
  return 0;
}

