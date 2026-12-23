
undefined8 vdbePmaReadBlob(long *param_1,int param_2,long *param_3)

{
  bool bVar1;
  long lVar2;
  int iVar3;
  ____u8 dest;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  int iVar7;
  int iVar8;
  long lVar9;
  ____const_u8 local_38;
  
  lVar5 = *param_1;
  if (param_1[8] == 0) {
    iVar7 = (int)param_1[7];
    lVar6 = (long)iVar7;
    lVar9 = 0;
    if (lVar6 != 0) {
      lVar9 = lVar5 / lVar6;
    }
    lVar9 = lVar5 - lVar9 * lVar6;
    if (lVar9 == 0) {
      lVar2 = param_1[1] - lVar5;
      if (lVar6 <= param_1[1] - lVar5) {
        lVar2 = lVar6;
      }
      uVar4 = (**(code **)(*(long *)param_1[3] + 0x10))((long *)param_1[3],param_1[6],lVar2);
      if ((int)uVar4 != 0) {
        return uVar4;
      }
      iVar7 = (int)param_1[7];
    }
    iVar7 = iVar7 - (int)lVar9;
    iVar8 = param_2 - iVar7;
    if (iVar8 != 0 && iVar7 <= param_2) {
      iVar3 = (int)param_1[2];
      if (iVar3 < param_2) {
        lVar5 = 0x80;
        if (0x3f < iVar3) {
          lVar5 = (long)iVar3 << 1;
        }
        do {
          lVar6 = lVar5;
          lVar5 = lVar6 << 1;
        } while (lVar6 < param_2);
        dest = (____u8)sqlite3Realloc(param_1[4],lVar6);
        if (dest == (____u8)0x0) {
          return 7;
        }
        *(int *)(param_1 + 2) = (int)lVar6;
        param_1[4] = (long)dest;
      }
      else {
        dest = (____u8)param_1[4];
      }
      memcpyFast(dest,(____const_u8)(param_1[6] + lVar9),(long)iVar7);
      *param_1 = *param_1 + (long)iVar7;
      if (0 < iVar8) {
        do {
          iVar7 = iVar8;
          if ((int)param_1[7] <= iVar8) {
            iVar7 = (int)param_1[7];
          }
          uVar4 = vdbePmaReadBlob(param_1,iVar7,&local_38);
          if ((int)uVar4 != 0) {
            return uVar4;
          }
          memcpyFast((____u8)(param_1[4] + (long)(param_2 - iVar8)),local_38,(long)iVar7);
          iVar3 = iVar8 - iVar7;
          bVar1 = iVar7 <= iVar8;
          iVar8 = iVar3;
        } while (iVar3 != 0 && bVar1);
      }
      *param_3 = param_1[4];
      return 0;
    }
    lVar5 = param_1[6] + lVar9;
    lVar9 = *param_1 + (long)param_2;
  }
  else {
    lVar9 = lVar5 + param_2;
    lVar5 = param_1[8] + lVar5;
  }
  *param_3 = lVar5;
  *param_1 = lVar9;
  return 0;
}

