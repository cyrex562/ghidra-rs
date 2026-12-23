
void printfFunc(long *param_1,int param_2,long *param_3)

{
  ulong uVar1;
  long lVar2;
  long lVar3;
  long local_60;
  long local_58;
  undefined4 local_50;
  int local_4c;
  uint local_48;
  undefined2 local_44;
  int local_40 [2];
  long *local_38;
  
  if ((0 < param_2) && (lVar2 = *param_3, lVar2 != 0)) {
    lVar3 = *(long *)(*param_1 + 0x28);
    if ((((*(ushort *)(lVar2 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar2 + 10) == '\x01')) {
      lVar2 = *(long *)(lVar2 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar2 + 8) & 1) != 0) {
        return;
      }
      lVar2 = valueToText(lVar2,1);
    }
    if (lVar2 != 0) {
      local_38 = param_3 + 1;
      local_4c = *(int *)(lVar3 + 0x88);
      local_40[1] = 0;
      local_50 = 0;
      local_58 = 0;
      local_48 = 0;
      local_44 = 0x200;
      local_60 = lVar3;
      local_40[0] = param_2 + -1;
      sqlite3_str_appendf(&local_60,lVar2,local_40);
      uVar1 = (ulong)local_48;
      if (((local_58 == 0) || (*(undefined1 *)(local_58 + uVar1) = 0, local_4c == 0)) ||
         ((local_44._1_1_ >> 2 & 1) != 0)) {
        lVar2 = local_58;
      }
      else {
        lVar2 = strAccumFinishRealloc(&local_60);
      }
      setResultStrOrError(param_1,lVar2,uVar1,1,sqlite3OomFault);
    }
  }
  return;
}

