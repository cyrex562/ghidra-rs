
/* WARNING: Removing unreachable block (ram,0x000140001ae7) */
/* WARNING: Removing unreachable block (ram,0x000140001ad5) */
/* WARNING: Removing unreachable block (ram,0x000140001ac3) */
/* WARNING: Removing unreachable block (ram,0x000140001a9c) */
/* WARNING: Removing unreachable block (ram,0x000140001a17) */
/* WARNING: Removing unreachable block (ram,0x0001400019f2) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_1400019e0(void)

{
  int *piVar1;
  uint *puVar2;
  longlong lVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  byte bVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  ulonglong in_XCR0;
  
  piVar1 = (int *)cpuid_basic_info(0);
  iVar4 = *piVar1;
  puVar2 = (uint *)cpuid_Version_info(1);
  uVar5 = puVar2[3];
  if ((piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e) && piVar1[1] == 0x756e6547) {
    uVar8 = *puVar2 & 0xfff3ff0;
    _DAT_140003010 = 0x8000;
    _DAT_140003018 = 0xffffffffffffffff;
    if ((((uVar8 == 0x106c0) || (uVar8 == 0x20660)) || (uVar8 == 0x20670)) ||
       ((uVar8 - 0x30650 < 0x21 &&
        ((0x100010001U >> ((ulonglong)(uVar8 - 0x30650) & 0x3f) & 1) != 0)))) {
      DAT_14000310c = DAT_14000310c | 1;
    }
  }
  uVar13 = 0;
  uVar8 = 0;
  uVar11 = 0;
  if (iVar4 < 7) {
    uVar12 = 0;
    uVar10 = 0;
  }
  else {
    piVar1 = (int *)cpuid_Extended_Feature_Enumeration_info(7);
    uVar12 = piVar1[1];
    uVar10 = piVar1[2];
    if ((uVar12 >> 9 & 1) != 0) {
      DAT_14000310c = DAT_14000310c | 2;
    }
    if (0 < *piVar1) {
      lVar3 = cpuid_Extended_Feature_Enumeration_info(7);
      uVar13 = *(uint *)(lVar3 + 8);
    }
    if (0x23 < iVar4) {
      lVar3 = cpuid(0x24);
      uVar8 = *(uint *)(lVar3 + 4);
    }
    if (0x28 < iVar4) {
      lVar3 = cpuid(0x29);
      uVar11 = *(uint *)(lVar3 + 4);
    }
  }
  _DAT_140003008 = 1;
  DAT_14000300c = 2;
  uVar6 = DAT_140003020 & 0xfffffffffffffffe;
  if ((uVar5 >> 0x14 & 1) != 0) {
    _DAT_140003008 = 2;
    DAT_14000300c = 6;
    uVar6 = DAT_140003020 & 0xffffffffffffffee;
  }
  DAT_140003020 = uVar6;
  if ((uVar5 >> 0x1b & 1) == 0) {
    return 0;
  }
  uVar6 = xinuse(0);
  uVar9 = in_XCR0 & uVar6 & 0xffffffff;
  uVar6 = DAT_140003020;
  if (((uVar5 >> 0x1c & 1) == 0) || (bVar7 = (byte)uVar9, (bVar7 & 6) != 6)) goto LAB_140001c54;
  _DAT_140003008 = 3;
  uVar5 = DAT_14000300c | 8;
  if ((uVar12 & 0x20) == 0) {
LAB_140001bfa:
    DAT_140003020 = uVar6;
    DAT_14000300c = uVar5;
    uVar5 = DAT_14000300c;
    uVar6 = DAT_140003020;
  }
  else {
    _DAT_140003008 = 5;
    uVar5 = DAT_14000300c | 0x28;
    uVar6 = DAT_140003020 & 0xfffffffffffffffd;
    if ((uVar12 & 0xd0030000) == 0xd0030000) {
      if ((bVar7 & 0xe0) != 0xe0) goto LAB_140001bfa;
      DAT_14000300c = DAT_14000300c | 0x68;
      _DAT_140003008 = 6;
      uVar5 = DAT_14000300c;
      uVar6 = DAT_140003020 & 0xffffffffffffffd9;
    }
  }
  DAT_140003020 = uVar6;
  DAT_14000300c = uVar5;
  if ((uVar10 >> 0x17 & 1) != 0) {
    DAT_140003020 = DAT_140003020 & 0xfffffffffeffffff;
  }
  uVar6 = DAT_140003020;
  if (((uVar13 >> 0x13 & 1) != 0) && ((bVar7 & 0xe0) == 0xe0)) {
    _DAT_140003110 = uVar8 & 0xff;
    uVar6 = DAT_140003020 & 0xfffffffffeffffd0;
    if (1 < _DAT_140003110) {
      uVar6 = DAT_140003020 & 0xfffffffffeffff90;
    }
  }
LAB_140001c54:
  DAT_140003020 = uVar6;
  if ((((uVar13 >> 0x15 & 1) != 0) && ((uVar11 & 1) != 0)) && ((uVar9 >> 0x13 & 1) != 0)) {
    DAT_140003020 = DAT_140003020 & 0xffffffffffffff7f;
  }
  return 0;
}

