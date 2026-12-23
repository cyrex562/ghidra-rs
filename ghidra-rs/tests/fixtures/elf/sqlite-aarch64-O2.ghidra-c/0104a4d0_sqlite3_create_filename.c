
____u8 sqlite3_create_filename
                 (c_char *param_1,c_char *param_2,c_char *param_3,int param_4,undefined8 *param_5)

{
  ____u8 puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  usize uVar5;
  usize uVar6;
  usize uVar7;
  ____u8 puVar8;
  ____u8 dest;
  c_char *s;
  long lVar9;
  ulong uVar10;
  undefined8 *puVar11;
  
  uVar5 = strlen(param_1);
  uVar6 = strlen(param_2);
  uVar7 = strlen(param_3);
  uVar3 = param_4 * 2;
  lVar9 = uVar5 + uVar6 + uVar7 + 10;
  if (0 < param_4) {
    uVar2 = uVar3;
    if ((int)uVar3 < 2) {
      uVar2 = 1;
    }
    uVar10 = (ulong)uVar2;
    puVar11 = param_5;
    do {
      uVar5 = strlen((c_char *)*puVar11);
      uVar10 = uVar10 - 1;
      lVar9 = lVar9 + uVar5 + 1;
      puVar11 = puVar11 + 1;
    } while (uVar10 != 0);
  }
  iVar4 = sqlite3_initialize();
  if (iVar4 == 0) {
    puVar8 = (____u8)sqlite3Malloc(lVar9);
    dest = puVar8;
    if (puVar8 != (____u8)0x0) {
      dest = puVar8 + 4;
      puVar8[0] = 0;
      puVar8[1] = 0;
      puVar8[2] = 0;
      puVar8[3] = 0;
      uVar5 = strlen(param_1);
      memcpyFast(dest,param_1,uVar5 + 1);
      puVar8 = dest + uVar5;
      if (0 < param_4) {
        if ((int)uVar3 < 2) {
          uVar3 = 1;
        }
        uVar10 = (ulong)uVar3;
        do {
          s = (c_char *)*param_5;
          uVar5 = strlen(s);
          memcpyFast(puVar8 + 1,s,uVar5 + 1);
          puVar8 = puVar8 + 1 + uVar5;
          uVar10 = uVar10 - 1;
          param_5 = param_5 + 1;
        } while (uVar10 != 0);
      }
      puVar1 = puVar8 + 2;
      puVar8[1] = 0;
      uVar5 = strlen(param_2);
      memcpyFast(puVar1,param_2,uVar5 + 1);
      puVar1 = puVar1 + uVar5 + 1;
      uVar5 = strlen(param_3);
      memcpyFast(puVar1,param_3,uVar5 + 1);
      (puVar1 + uVar5 + 1)[0] = 0;
      (puVar1 + uVar5 + 1)[1] = 0;
    }
  }
  else {
    dest = (____u8)0x0;
  }
  return dest;
}

