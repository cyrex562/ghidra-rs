
long sqlite3SrcListAppendList(long *param_1,long param_2,int *param_3)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined8 uVar4;
  
  if (param_3 != (int *)0x0) {
    lVar2 = sqlite3SrcListEnlarge(param_1,param_2,*param_3,1);
    if (lVar2 == 0) {
      sqlite3SrcListDelete(*param_1,param_3);
    }
    else {
      memcpyFast((____u8)(lVar2 + 0x78),(____const_u8)(param_3 + 2),(long)*param_3 * 0x70);
      lVar3 = *param_1;
      if (lVar3 != 0) {
        if (*(long *)(lVar3 + 0x2f8) != 0) {
          measureAllocationSize(lVar3,param_3);
          return lVar2;
        }
        if (param_3 < *(int **)(lVar3 + 0x1e8)) {
          if (*(int **)(lVar3 + 0x1d8) <= param_3) {
            uVar4 = *(undefined8 *)(lVar3 + 0x1d0);
            *(int **)(lVar3 + 0x1d0) = param_3;
            *(undefined8 *)param_3 = uVar4;
            return lVar2;
          }
          if (*(int **)(lVar3 + 0x1e0) <= param_3) {
            uVar4 = *(undefined8 *)(lVar3 + 0x1c0);
            *(int **)(lVar3 + 0x1c0) = param_3;
            *(undefined8 *)param_3 = uVar4;
            return lVar2;
          }
        }
      }
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(param_3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(param_3);
      param_2 = lVar2;
    }
  }
  return param_2;
}

