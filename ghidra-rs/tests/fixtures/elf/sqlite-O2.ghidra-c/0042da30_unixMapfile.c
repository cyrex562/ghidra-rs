
undefined8 unixMapfile(long param_1,long param_2)

{
  undefined4 uVar1;
  long lVar2;
  long lVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  undefined8 uVar7;
  int *piVar8;
  char *pcVar9;
  char *pcVar10;
  char *pcVar11;
  long in_FS_OFFSET;
  undefined1 local_b8 [48];
  long local_88;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)(param_1 + 0x4c) < 1) {
    if (param_2 < 0) {
      iVar4 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_1 + 0x18),local_b8);
      param_2 = local_88;
      if (iVar4 != 0) {
        uVar7 = 0x70a;
        goto LAB_0042da7b;
      }
    }
    lVar2 = *(long *)(param_1 + 0x50);
    lVar5 = *(long *)(param_1 + 0x60);
    if (param_2 <= *(long *)(param_1 + 0x60)) {
      lVar5 = param_2;
    }
    if (lVar2 != lVar5) {
      lVar3 = *(long *)(param_1 + 0x68);
      uVar1 = *(undefined4 *)(param_1 + 0x18);
      if (lVar3 == 0) {
        pcVar11 = "mmap";
LAB_0042db8f:
        lVar6 = (*(code *)PTR_mmap64_004db418)(0,lVar5,1,1,uVar1,0);
      }
      else {
        if (lVar2 != *(long *)(param_1 + 0x58)) {
          (*(code *)PTR_munmap_004db430)(lVar3 + lVar2,*(long *)(param_1 + 0x58) - lVar2);
        }
        pcVar11 = "mremap";
        lVar6 = (*(code *)PTR_mremap_004db448)(lVar3,lVar2,lVar5,1);
        if (0xfffffffffffffffd < lVar6 - 1U) {
          (*(code *)PTR_munmap_004db430)(lVar3,lVar2);
          if (lVar6 == 0) goto LAB_0042db8f;
        }
      }
      if (lVar6 == -1) {
        pcVar10 = *(char **)(param_1 + 0x38);
        piVar8 = __errno_location();
        iVar4 = *piVar8;
        pcVar9 = strerror(iVar4);
        if (pcVar10 == (char *)0x0) {
          pcVar10 = "";
        }
        sqlite3_log(0,"os_unix.c:%d: (%d) %s(%s) - %s",0x9a0e,iVar4,pcVar11,pcVar10,pcVar9);
        *(undefined8 *)(param_1 + 0x60) = 0;
        lVar5 = 0;
        lVar6 = 0;
      }
      *(long *)(param_1 + 0x68) = lVar6;
      *(long *)(param_1 + 0x50) = lVar5;
      *(long *)(param_1 + 0x58) = lVar5;
    }
  }
  uVar7 = 0;
LAB_0042da7b:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7;
}

