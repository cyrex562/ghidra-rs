
void insertElement(long param_1,int *param_2,long *param_3)

{
  long lVar1;
  undefined8 *puVar2;
  
  if (param_2 != (int *)0x0) {
    if (*param_2 == 0) {
      *param_2 = 1;
      *(long **)(param_2 + 2) = param_3;
    }
    else {
      lVar1 = *(long *)(param_2 + 2);
      *(long **)(param_2 + 2) = param_3;
      *param_2 = *param_2 + 1;
      if (lVar1 != 0) {
        puVar2 = *(undefined8 **)(lVar1 + 8);
        *param_3 = lVar1;
        param_3[1] = (long)puVar2;
        if (puVar2 == (undefined8 *)0x0) {
          *(long **)(param_1 + 8) = param_3;
          *(long **)(lVar1 + 8) = param_3;
          return;
        }
        *puVar2 = param_3;
        *(long **)(lVar1 + 8) = param_3;
        return;
      }
    }
  }
  lVar1 = *(long *)(param_1 + 8);
  *param_3 = lVar1;
  if (lVar1 != 0) {
    *(long **)(lVar1 + 8) = param_3;
  }
  param_3[1] = 0;
  *(long **)(param_1 + 8) = param_3;
  return;
}

