
void statInit(long *param_1,undefined8 param_2,long *param_3)

{
  uint uVar1;
  ushort uVar2;
  int iVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined8 *puVar6;
  ____u8 dest;
  long lVar7;
  usize len;
  
  puVar6 = (undefined8 *)*param_3;
  uVar2 = *(ushort *)(puVar6 + 1);
  lVar7 = *(long *)(*param_1 + 0x28);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar6[2] == 0)) {
        iVar3 = 0;
      }
      else {
        iVar3 = memIntValue();
      }
    }
    else {
      iVar3 = doubleToInt64(*puVar6);
    }
  }
  else {
    iVar3 = (int)*puVar6;
  }
  puVar6 = (undefined8 *)param_3[1];
  uVar1 = iVar3 + 1U & 0xfffffffe;
  uVar2 = *(ushort *)(puVar6 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar6[2] == 0)) {
        uVar4 = 0;
      }
      else {
        uVar4 = memIntValue();
      }
    }
    else {
      uVar4 = doubleToInt64(*puVar6);
    }
  }
  else {
    uVar4 = (undefined4)*puVar6;
  }
  len = (usize)(int)(uVar1 * 8 + 0x30);
  if (lVar7 == 0) {
    dest = (____u8)sqlite3Malloc(len);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(lVar7,len);
  }
  if (dest == (____u8)0x0) {
    lVar7 = *param_1;
    if ((*(ushort *)(lVar7 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar7 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
      lVar7 = *param_1;
    }
    lVar7 = *(long *)(lVar7 + 0x28);
    *(undefined4 *)((long)param_1 + 0x24) = 7;
    if ((*(char *)(lVar7 + 99) == '\0') && (*(char *)(lVar7 + 100) == '\0')) {
      *(undefined1 *)(lVar7 + 99) = 1;
      if (0 < *(int *)(lVar7 + 0xdc)) {
        *(undefined4 *)(lVar7 + 400) = 1;
      }
      *(undefined2 *)(lVar7 + 0x19c) = 0;
      *(int *)(lVar7 + 0x198) = *(int *)(lVar7 + 0x198) + 1;
      if (*(long *)(lVar7 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar7 + 0x158) + 0x18) = 7;
      }
    }
    return;
  }
  fastMemset(dest,0,len);
  puVar6 = (undefined8 *)param_3[2];
  *(long *)dest = lVar7;
  uVar2 = *(ushort *)(puVar6 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar6[2] == 0)) {
        uVar5 = 0;
      }
      else {
        uVar5 = memIntValue();
      }
    }
    else {
      uVar5 = doubleToInt64(*puVar6);
    }
  }
  else {
    uVar5 = (undefined4)*puVar6;
  }
  puVar6 = (undefined8 *)param_3[3];
  *(undefined4 *)(dest + 8) = uVar5;
  dest[0xc] = 0;
  dest[0xd] = 0;
  dest[0xe] = 0;
  dest[0xf] = 0;
  uVar2 = *(ushort *)(puVar6 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar6[2] == 0)) {
        uVar5 = 0;
      }
      else {
        uVar5 = memIntValue(puVar6);
      }
    }
    else {
      uVar5 = doubleToInt64(*puVar6);
    }
  }
  else {
    uVar5 = (undefined4)*puVar6;
  }
  *(undefined4 *)(dest + 0x10) = uVar5;
  *(int *)(dest + 0x14) = iVar3;
  *(undefined4 *)(dest + 0x18) = uVar4;
  dest[0x1c] = 0;
  *(____u8 *)(dest + 0x20) = dest + 0x30 + (long)(int)uVar1 * 4;
  *(____u8 *)(dest + 0x28) = dest + 0x30;
  setResultStrOrError(param_1,dest,0x30,0,statAccumDestructor);
  return;
}

