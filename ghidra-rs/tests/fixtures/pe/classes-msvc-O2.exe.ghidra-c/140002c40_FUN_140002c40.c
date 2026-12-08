
/* WARNING: Removing unreachable block (ram,0x000140002d47) */
/* WARNING: Removing unreachable block (ram,0x000140002d35) */
/* WARNING: Removing unreachable block (ram,0x000140002d23) */
/* WARNING: Removing unreachable block (ram,0x000140002cfc) */
/* WARNING: Removing unreachable block (ram,0x000140002c77) */
/* WARNING: Removing unreachable block (ram,0x000140002c52) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140002c40(void)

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
    _DAT_140006008 = 0x8000;
    _DAT_140006010 = 0xffffffffffffffff;
    if ((((uVar8 == 0x106c0) || (uVar8 == 0x20660)) || (uVar8 == 0x20670)) ||
       ((uVar8 - 0x30650 < 0x21 &&
        ((0x100010001U >> ((ulonglong)(uVar8 - 0x30650) & 0x3f) & 1) != 0)))) {
      DAT_140006270 = DAT_140006270 | 1;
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
      DAT_140006270 = DAT_140006270 | 2;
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
  DAT_140006000 = 1;
  DAT_140006004 = 2;
  uVar6 = DAT_140006018 & 0xfffffffffffffffe;
  if ((uVar5 >> 0x14 & 1) != 0) {
    DAT_140006000 = 2;
    DAT_140006004 = 6;
    uVar6 = DAT_140006018 & 0xffffffffffffffee;
  }
  DAT_140006018 = uVar6;
  if ((uVar5 >> 0x1b & 1) == 0) {
    return 0;
  }
  uVar6 = xinuse(0);
  uVar9 = in_XCR0 & uVar6 & 0xffffffff;
  uVar6 = DAT_140006018;
  if (((uVar5 >> 0x1c & 1) == 0) || (bVar7 = (byte)uVar9, (bVar7 & 6) != 6)) goto LAB_140002eb4;
  DAT_140006000 = 3;
  uVar5 = DAT_140006004 | 8;
  if ((uVar12 & 0x20) == 0) {
LAB_140002e5a:
    DAT_140006018 = uVar6;
    DAT_140006004 = uVar5;
    uVar5 = DAT_140006004;
    uVar6 = DAT_140006018;
  }
  else {
    DAT_140006000 = 5;
    uVar5 = DAT_140006004 | 0x28;
    uVar6 = DAT_140006018 & 0xfffffffffffffffd;
    if ((uVar12 & 0xd0030000) == 0xd0030000) {
      if ((bVar7 & 0xe0) != 0xe0) goto LAB_140002e5a;
      DAT_140006004 = DAT_140006004 | 0x68;
      DAT_140006000 = 6;
      uVar5 = DAT_140006004;
      uVar6 = DAT_140006018 & 0xffffffffffffffd9;
    }
  }
  DAT_140006018 = uVar6;
  DAT_140006004 = uVar5;
  if ((uVar10 >> 0x17 & 1) != 0) {
    DAT_140006018 = DAT_140006018 & 0xfffffffffeffffff;
  }
  uVar6 = DAT_140006018;
  if (((uVar13 >> 0x13 & 1) != 0) && ((bVar7 & 0xe0) == 0xe0)) {
    _DAT_140006274 = uVar8 & 0xff;
    uVar6 = DAT_140006018 & 0xfffffffffeffffd0;
    if (1 < _DAT_140006274) {
      uVar6 = DAT_140006018 & 0xfffffffffeffff90;
    }
  }
LAB_140002eb4:
  DAT_140006018 = uVar6;
  if ((((uVar13 >> 0x15 & 1) != 0) && ((uVar11 & 1) != 0)) && ((uVar9 >> 0x13 & 1) != 0)) {
    DAT_140006018 = DAT_140006018 & 0xffffffffffffff7f;
  }
  return 0;
}

