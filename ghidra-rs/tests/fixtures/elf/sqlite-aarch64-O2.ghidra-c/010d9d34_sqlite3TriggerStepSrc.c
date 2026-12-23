
undefined8 * sqlite3TriggerStepSrc(long *param_1,long param_2)

{
  int iVar1;
  usize uVar2;
  ____u8 dest;
  undefined8 *puVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  c_char *s;
  
  s = *(c_char **)(param_2 + 0x18);
  lVar7 = *param_1;
  if (s == (c_char *)0x0) {
    dest = (____u8)0x0;
  }
  else {
    uVar2 = strlen(s);
    if (lVar7 == 0) {
      dest = (____u8)sqlite3Malloc(uVar2 + 1);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(lVar7,uVar2 + 1);
    }
    if (dest != (____u8)0x0) {
      memcpyFast(dest,s,uVar2 + 1);
    }
  }
  puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x78);
  if (puVar3 != (undefined8 *)0x0) {
    puVar3[2] = 0;
    puVar3[1] = 0;
    puVar3[10] = 0;
    puVar3[9] = 0;
    puVar3[4] = 0;
    puVar3[3] = 0;
    puVar3[0xc] = 0;
    puVar3[0xb] = 0;
    puVar3[0xe] = 0;
    puVar3[0xd] = 0;
    puVar3[8] = 0;
    puVar3[7] = 0;
    puVar3[6] = 0;
    puVar3[5] = 0;
    puVar3[2] = 0;
    puVar3[3] = 0;
    lVar5 = *(long *)(param_2 + 8);
    lVar6 = *(long *)(lVar7 + 0x20);
    *(undefined4 *)(puVar3 + 9) = 0xffffffff;
    puVar3[3] = dest;
    lVar5 = *(long *)(lVar5 + 0x28);
    lVar6 = *(long *)(lVar6 + 0x38);
    *puVar3 = 0x100000001;
    if (lVar5 != lVar6) {
      puVar3[1] = lVar5;
    }
    if (*(long *)(param_2 + 0x20) == 0) {
      return puVar3;
    }
    uVar4 = sqlite3SrcListDup(lVar7,*(long *)(param_2 + 0x20),0);
    puVar3 = (undefined8 *)sqlite3SrcListAppendList(param_1,puVar3,uVar4);
    return puVar3;
  }
  if (dest != (____u8)0x0) {
    if (lVar7 != 0) {
      if (*(long *)(lVar7 + 0x2f8) != 0) {
        measureAllocationSize(lVar7,dest);
        return (undefined8 *)0x0;
      }
      if (dest < *(____u8 *)(lVar7 + 0x1e8)) {
        if (*(____u8 *)(lVar7 + 0x1d8) <= dest) {
          uVar4 = *(undefined8 *)(lVar7 + 0x1d0);
          *(____u8 *)(lVar7 + 0x1d0) = dest;
          *(undefined8 *)dest = uVar4;
          return (undefined8 *)0x0;
        }
        if (*(____u8 *)(lVar7 + 0x1e0) <= dest) {
          uVar4 = *(undefined8 *)(lVar7 + 0x1c0);
          *(____u8 *)(lVar7 + 0x1c0) = dest;
          *(undefined8 *)dest = uVar4;
          return (undefined8 *)0x0;
        }
      }
    }
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
  return (undefined8 *)0x0;
}

