
undefined8 unixRead(long param_1,void *param_2,int param_3,long param_4)

{
  long lVar1;
  int iVar2;
  int iVar3;
  __off64_t _Var4;
  int *piVar5;
  undefined8 uVar6;
  void *pvVar7;
  int iVar8;
  void *pvVar9;
  size_t __n;
  int local_44;
  
  lVar1 = *(long *)(param_1 + 0x50);
  pvVar9 = param_2;
  if (param_4 < lVar1) {
    pvVar7 = (void *)(*(long *)(param_1 + 0x68) + param_4);
    if (param_3 + param_4 <= lVar1) {
      memcpy(param_2,pvVar7,(long)param_3);
      return 0;
    }
    iVar8 = (int)lVar1 - (int)param_4;
    __n = (size_t)iVar8;
    param_3 = param_3 - iVar8;
    pvVar9 = (void *)((long)param_2 + __n);
    param_4 = param_4 + __n;
    memcpy(param_2,pvVar7,__n);
  }
  local_44 = 0;
  pvVar7 = pvVar9;
  iVar8 = param_3;
  while( true ) {
    _Var4 = lseek64(*(int *)(param_1 + 0x18),param_4,0);
    if (_Var4 < 0) {
      piVar5 = __errno_location();
      iVar3 = *piVar5;
      *(int *)(param_1 + 0x20) = iVar3;
      if (param_3 == -1) {
        return 0;
      }
      goto LAB_0040667b;
    }
    iVar2 = (*(code *)PTR_read_004db2c8)(*(undefined4 *)(param_1 + 0x18),pvVar7,(long)iVar8);
    if (iVar8 == iVar2) break;
    if (iVar2 < 0) {
      piVar5 = __errno_location();
      iVar3 = *piVar5;
      if (iVar3 != 4) {
        *(int *)(param_1 + 0x20) = iVar3;
        if (param_3 == iVar2) {
          return 0;
        }
LAB_0040667b:
        if (iVar3 < 7) {
          uVar6 = 0x10a;
          if (4 < iVar3) {
            uVar6 = 0x210a;
          }
          return uVar6;
        }
        uVar6 = 0x10a;
        if (iVar3 == 0x22) {
          uVar6 = 0x210a;
        }
        return uVar6;
      }
    }
    else {
      if (iVar2 == 0) goto LAB_004066f0;
      iVar8 = iVar8 - iVar2;
      local_44 = local_44 + iVar2;
      param_4 = param_4 + iVar2;
      pvVar7 = (void *)((long)pvVar7 + (long)iVar2);
    }
  }
  local_44 = local_44 + iVar8;
LAB_004066f0:
  if (param_3 == local_44) {
    return 0;
  }
  if (-1 < local_44) {
    *(undefined4 *)(param_1 + 0x20) = 0;
    memset((void *)((long)pvVar9 + (long)local_44),0,(long)(param_3 - local_44));
    return 0x20a;
  }
  iVar3 = *(int *)(param_1 + 0x20);
  goto LAB_0040667b;
}

