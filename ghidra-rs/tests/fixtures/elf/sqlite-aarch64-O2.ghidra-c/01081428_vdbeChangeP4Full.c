
void vdbeChangeP4Full(long *param_1,long param_2,c_char *param_3,uint param_4)

{
  char cVar1;
  ____u8 dest;
  undefined1 uVar2;
  int iVar3;
  usize uVar4;
  long lVar5;
  
  cVar1 = *(char *)(param_2 + 1);
  lVar5 = param_2;
  do {
    if (cVar1 != '\0') {
      freeP4(*param_1,(int)cVar1,*(undefined8 *)(lVar5 + 0x10));
      *(undefined1 *)(lVar5 + 1) = 0;
      *(undefined8 *)(lVar5 + 0x10) = 0;
    }
    if (-1 < (int)param_4) {
      if (param_4 == 0) {
        if (param_3 != (c_char *)0x0) {
          uVar4 = strlen(param_3);
          uVar4 = uVar4 & 0x3fffffff;
          goto LAB_01081544;
        }
LAB_01081570:
        dest = (____u8)0x0;
      }
      else {
        if (param_3 == (c_char *)0x0) goto LAB_01081570;
        uVar4 = (usize)param_4;
LAB_01081544:
        dest = (____u8)sqlite3DbMallocRawNN(*param_1,uVar4 + 1);
        if (dest != (____u8)0x0) {
          memcpyFast(dest,param_3,uVar4);
          dest[uVar4] = 0;
        }
      }
      uVar2 = 0xf9;
      *(____u8 *)(param_2 + 0x10) = dest;
      goto LAB_0108157c;
    }
    if (*(char *)(*param_1 + 99) != '\0') {
      if (param_4 == 0xfffffff4) {
        return;
      }
      freeP4(*param_1,param_4,param_3);
      return;
    }
    iVar3 = (int)((ulong)(lVar5 - param_1[0x12]) >> 3) * -0x55555555;
    if (iVar3 < 0) {
      iVar3 = (int)param_1[0x13] + -1;
    }
    lVar5 = param_1[0x12] + (long)iVar3 * 0x18;
    cVar1 = *(char *)(lVar5 + 1);
  } while (cVar1 != '\0');
  if (param_4 == 0xfffffffd) {
    *(int *)(lVar5 + 0x10) = (int)param_3;
    uVar2 = 0xfd;
LAB_0108157c:
    *(undefined1 *)(lVar5 + 1) = uVar2;
  }
  else if (param_3 != (c_char *)0x0) {
    *(c_char **)(lVar5 + 0x10) = param_3;
    *(char *)(lVar5 + 1) = (char)param_4;
    if (param_4 == 0xfffffff4) {
      *(int *)(param_3 + 0x18) = *(int *)(param_3 + 0x18) + 1;
    }
  }
  return;
}

