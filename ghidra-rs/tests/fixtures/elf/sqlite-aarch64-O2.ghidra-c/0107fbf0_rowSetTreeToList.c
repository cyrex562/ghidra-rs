
void rowSetTreeToList(long param_1,long *param_2,long *param_3)

{
  long lVar1;
  long local_28;
  
  do {
    lVar1 = param_1;
    if (*(long *)(lVar1 + 0x10) == 0) {
      *param_2 = lVar1;
    }
    else {
      rowSetTreeToList(*(long *)(lVar1 + 0x10),param_2,&local_28);
      *(long *)(local_28 + 8) = lVar1;
    }
    param_2 = (long *)(lVar1 + 8);
    param_1 = *param_2;
  } while (*param_2 != 0);
  *param_3 = lVar1;
  return;
}

