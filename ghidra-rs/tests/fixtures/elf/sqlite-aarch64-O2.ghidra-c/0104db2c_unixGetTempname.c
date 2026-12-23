
undefined8 unixGetTempname(int param_1,undefined1 *param_2)

{
  long *plVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  uint uVar6;
  long *plVar7;
  undefined8 local_d0 [2];
  uint local_c0;
  
  lVar5 = 6;
  *param_2 = 0;
  plVar1 = &azTempDirs;
  plVar7 = &sqlite3_temp_directory;
  while ((((plVar3 = plVar1, lVar4 = *plVar7, lVar4 == 0 ||
           (iVar2 = (*(code *)PTR_stat64_01118778)(lVar4,local_d0), iVar2 != 0)) ||
          ((local_c0 & 0xf000) != 0x4000)) ||
         (iVar2 = (*(code *)PTR_access_01118748)(lVar4,3), iVar2 != 0))) {
    if (lVar5 == 0) {
      return 0x190a;
    }
    lVar5 = lVar5 + -1;
    plVar1 = plVar3 + 1;
    plVar7 = plVar3;
  }
  uVar6 = 0;
  while( true ) {
    sqlite3_randomness(8,local_d0);
    param_2[(long)param_1 + -2] = 0;
    sqlite3_snprintf(param_1,param_2,"%s/etilqs_%llx%c",lVar4,local_d0[0],0);
    if ((param_2[(long)param_1 + -2] != '\0') || (10 < uVar6)) break;
    uVar6 = uVar6 + 1;
    iVar2 = (*(code *)PTR_access_01118748)(param_2,0);
    if (iVar2 != 0) {
      return 0;
    }
  }
  return 1;
}

