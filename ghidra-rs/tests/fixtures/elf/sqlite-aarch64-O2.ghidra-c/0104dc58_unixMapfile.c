
undefined8 unixMapfile(long param_1,long param_2)

{
  char *pcVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  int *piVar5;
  char *pcVar6;
  long lVar7;
  char *pcVar8;
  char *pcVar9;
  long lVar10;
  undefined1 auStack_d0 [48];
  long local_a0;
  
  if (0 < *(int *)(param_1 + 0x4c)) {
    return 0;
  }
  if (param_2 < 0) {
    iVar3 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_1 + 0x18),auStack_d0);
    if (iVar3 != 0) {
      return 0x70a;
    }
    param_2 = local_a0;
  }
  lVar7 = *(long *)(param_1 + 0x50);
  if (*(long *)(param_1 + 0x60) <= param_2) {
    param_2 = *(long *)(param_1 + 0x60);
  }
  if (param_2 == lVar7) {
    return 0;
  }
  lVar10 = *(long *)(param_1 + 0x68);
  uVar2 = *(undefined4 *)(param_1 + 0x18);
  if (lVar10 == 0) {
    pcVar8 = "mmap";
  }
  else {
    lVar4 = *(long *)(param_1 + 0x58) - lVar7;
    if (lVar4 != 0) {
      (*(code *)PTR_munmap_01118940)(lVar10 + lVar7,lVar4);
    }
    lVar4 = (*(code *)PTR_mremap_01118958)(lVar10,lVar7,param_2,1);
    if (0xfffffffffffffffd < lVar4 - 1U) {
      (*(code *)PTR_munmap_01118940)(lVar10,lVar7);
    }
    pcVar8 = "mremap";
    if (lVar4 != 0) goto joined_r0x0104ddb4;
  }
  lVar4 = (*(code *)PTR_mmap64_01118928)(0,param_2,1,1,uVar2,0);
joined_r0x0104ddb4:
  if (lVar4 == -1) {
    pcVar9 = *(char **)(param_1 + 0x38);
    piVar5 = __errno_location();
    iVar3 = *piVar5;
    pcVar6 = strerror(iVar3);
    pcVar1 = "";
    if (pcVar9 != (char *)0x0) {
      pcVar1 = pcVar9;
    }
    sqlite3_log(0,"os_unix.c:%d: (%d) %s(%s) - %s",0x9a0e,iVar3,pcVar8,pcVar1,pcVar6);
    lVar4 = 0;
    param_2 = 0;
    *(undefined8 *)(param_1 + 0x60) = 0;
  }
  *(long *)(param_1 + 0x68) = lVar4;
  *(long *)(param_1 + 0x50) = param_2;
  *(long *)(param_1 + 0x58) = param_2;
  return 0;
}

