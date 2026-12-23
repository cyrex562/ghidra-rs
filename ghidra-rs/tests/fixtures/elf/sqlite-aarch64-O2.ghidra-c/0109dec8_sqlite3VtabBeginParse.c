
void sqlite3VtabBeginParse(long *param_1,undefined8 param_2,undefined8 param_3,int *param_4)

{
  byte bVar1;
  uint uVar2;
  ____u8 puVar3;
  usize uVar4;
  char *pcVar5;
  ulong uVar6;
  long lVar7;
  byte bVar8;
  long *plVar9;
  undefined4 uVar10;
  undefined8 *puVar11;
  long lVar12;
  ulong uVar13;
  c_char *s;
  ____const_u8 src;
  
  sqlite3StartTable();
  puVar11 = (undefined8 *)param_1[0x27];
  if (puVar11 == (undefined8 *)0x0) {
    return;
  }
  lVar12 = *param_1;
  *(undefined1 *)((long)puVar11 + 0x3f) = 1;
  if ((param_4 != (int *)0x0) && (src = *(____const_u8 *)param_4, src != (____const_u8)0x0)) {
    uVar13 = (ulong)(uint)param_4[2];
    puVar3 = (____u8)sqlite3DbMallocRawNN(lVar12,uVar13 + 1);
    if (puVar3 != (____u8)0x0) {
      memcpyFast(puVar3,src,uVar13);
      puVar3[uVar13] = 0;
      bVar8 = *puVar3;
      if ((char)sqlite3CtypeMap[bVar8] < '\0') {
        uVar13 = 0;
        bVar1 = 0x5d;
        if (bVar8 != 0x5b) {
          bVar1 = bVar8;
        }
        uVar6 = 1;
        while( true ) {
          bVar8 = puVar3[(int)uVar6];
          if ((puVar3[(int)uVar6] == bVar1) &&
             (uVar6 = (long)(int)uVar6 + 1, bVar8 = bVar1, puVar3[uVar6] != bVar1)) break;
          puVar3[uVar13] = bVar8;
          uVar13 = uVar13 + 1;
          uVar6 = (ulong)((int)uVar6 + 1);
        }
        puVar3[uVar13 & 0xffffffff] = 0;
      }
      goto LAB_0109dfb0;
    }
  }
  puVar3 = (____u8)0x0;
LAB_0109dfb0:
  addModuleArgument(param_1,puVar11,puVar3);
  addModuleArgument(param_1,puVar11,0);
  s = (c_char *)*puVar11;
  if (s == (c_char *)0x0) {
    puVar3 = (____u8)0x0;
  }
  else {
    uVar4 = strlen(s);
    if (lVar12 == 0) {
      puVar3 = (____u8)sqlite3Malloc(uVar4 + 1);
    }
    else {
      puVar3 = (____u8)sqlite3DbMallocRawNN(lVar12,uVar4 + 1);
    }
    if (puVar3 != (____u8)0x0) {
      memcpyFast(puVar3,s,uVar4 + 1);
    }
  }
  addModuleArgument(param_1,puVar11,puVar3);
  *(int *)(param_1 + 0x1e) = (*param_4 + param_4[2]) - (int)param_1[0x1d];
  if ((undefined8 *)puVar11[9] != (undefined8 *)0x0) {
    if (puVar11[0xc] == 0) {
      lVar7 = -0x8000;
    }
    else {
      lVar7 = -0x100000000;
      plVar9 = (long *)(*(long *)(lVar12 + 0x20) + 0x18);
      do {
        lVar12 = *plVar9;
        lVar7 = lVar7 + 0x100000000;
        plVar9 = plVar9 + 4;
      } while (lVar12 != puVar11[0xc]);
      lVar7 = lVar7 >> 0x20;
    }
    lVar12 = *param_1;
    if (((*(code **)(lVar12 + 0x1f0) != (code *)0x0) && (*(char *)(lVar12 + 0xc5) == '\0')) &&
       (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar2 = (**(code **)(lVar12 + 0x1f0))
                        (*(undefined8 *)(lVar12 + 0x1f8),0x1d,*puVar11,*(undefined8 *)puVar11[9],
                         *(undefined8 *)(*(long *)(lVar12 + 0x20) + lVar7 * 0x20),param_1[0x2a]);
      if (uVar2 == 1) {
        uVar10 = 0x17;
        pcVar5 = "not authorized";
      }
      else {
        if ((uVar2 & 0xfffffffd) == 0) {
          return;
        }
        uVar10 = 1;
        pcVar5 = "authorizer malfunction";
      }
      sqlite3ErrorMsg(param_1,pcVar5);
      *(undefined4 *)(param_1 + 3) = uVar10;
    }
  }
  return;
}

