
wchar_t * FUN_140019210(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  char cVar2;
  uint uVar3;
  ulonglong *puVar4;
  wchar_t *pwVar5;
  undefined2 uVar6;
  ulonglong uVar7;
  char *pcVar8;
  
  if (param_1 == (longlong *)0x0) {
    return L"out of memory";
  }
  cVar2 = *(char *)((longlong)param_1 + 0x6d);
  if (((cVar2 != 'm') && (cVar2 != 'v')) && (cVar2 != -0x46)) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                  2.65303007563209e-314,param_4);
    return L"bad parameter or other API misuse";
  }
  if (*(char *)((longlong)param_1 + 99) != '\0') {
    return L"out of memory";
  }
  puVar4 = (ulonglong *)param_1[0x32];
  if (puVar4 == (ulonglong *)0x0) {
LAB_1400192b7:
    uVar3 = *(uint *)(param_1 + 10);
    uVar7 = (ulonglong)uVar3;
    if (uVar7 == 0x204) {
      pcVar8 = "abort due to ROLLBACK";
    }
    else if (uVar3 == 0x65) {
      pcVar8 = "no more rows available";
    }
    else if (uVar3 == 100) {
      pcVar8 = "another row available";
    }
    else {
      pcVar8 = "unknown error";
      if (((uint)(uVar7 & 0xff) < 0x1d) && ((0x1410004UL >> (uVar7 & 0x3f) & 1) == 0)) {
        pcVar8 = (&PTR_s_not_an_error_1401084f0)[uVar7 & 0xff];
      }
    }
    FUN_14000a390(param_1,uVar3,(longlong)pcVar8);
    puVar4 = (ulonglong *)param_1[0x32];
    if (puVar4 != (ulonglong *)0x0) {
      if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x02')) {
        pwVar5 = (wchar_t *)puVar4[2];
        cVar2 = *(char *)((longlong)param_1 + 99);
      }
      else if (((uint)puVar4[1] & 1) == 0) {
        pwVar5 = (wchar_t *)FUN_140033110(puVar4,2);
        cVar2 = *(char *)((longlong)param_1 + 99);
      }
      else {
        pwVar5 = (wchar_t *)0x0;
        cVar2 = *(char *)((longlong)param_1 + 99);
      }
      goto joined_r0x000140019395;
    }
    pwVar5 = (wchar_t *)0x0;
  }
  else {
    if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x02')) {
      pwVar5 = (wchar_t *)puVar4[2];
    }
    else {
      if (((uint)puVar4[1] & 1) != 0) goto LAB_1400192b7;
      pwVar5 = (wchar_t *)FUN_140033110(puVar4,2);
    }
    if (pwVar5 == (wchar_t *)0x0) goto LAB_1400192b7;
  }
  cVar2 = *(char *)((longlong)param_1 + 99);
joined_r0x000140019395:
  if ((cVar2 != '\0') && (*(int *)((longlong)param_1 + 0xe4) == 0)) {
    *(undefined1 *)((longlong)param_1 + 99) = 0;
    *(undefined4 *)(param_1 + 0x33) = 0;
    plVar1 = param_1 + 0x34;
    *(int *)plVar1 = (int)*plVar1 + -1;
    if ((int)*plVar1 == 0) {
      uVar6 = *(undefined2 *)((longlong)param_1 + 0x1a6);
    }
    else {
      uVar6 = 0;
    }
    *(undefined2 *)((longlong)param_1 + 0x1a4) = uVar6;
  }
  return pwVar5;
}

