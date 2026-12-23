
char * FUN_140013c40(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  char *pcVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return "out of memory";
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if (((cVar1 != 'm') && (cVar1 != 'v')) && (cVar1 != -0x46)) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                  2.65303007563209e-314,param_4);
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x294b1
                 );
    return "bad parameter or other API misuse";
  }
  if (*(char *)(param_1 + 99) != '\0') {
    return "out of memory";
  }
  uVar5 = *(uint *)(param_1 + 0x50);
  if (uVar5 == 0) {
    uVar3 = 0;
  }
  else {
    puVar2 = *(ulonglong **)(param_1 + 400);
    if (puVar2 != (ulonglong *)0x0) {
      if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
        pcVar4 = (char *)puVar2[2];
      }
      else {
        if (((uint)puVar2[1] & 1) != 0) goto LAB_140013d30;
        pcVar4 = (char *)FUN_140033110(puVar2,1);
      }
      if (pcVar4 != (char *)0x0) {
        return pcVar4;
      }
      uVar5 = *(uint *)(param_1 + 0x50);
    }
LAB_140013d30:
    if (uVar5 == 0x204) {
      return "abort due to ROLLBACK";
    }
    if (uVar5 == 0x65) {
      return "no more rows available";
    }
    if (uVar5 == 100) {
      return "another row available";
    }
    uVar3 = (ulonglong)(uVar5 & 0xff);
    if (0x1c < (uVar5 & 0xff)) goto LAB_140013d09;
  }
  if ((0x1410004UL >> (uVar3 & 0x3f) & 1) == 0) {
    return (&PTR_s_not_an_error_1401084f0)[uVar3];
  }
LAB_140013d09:
  return "unknown error";
}

