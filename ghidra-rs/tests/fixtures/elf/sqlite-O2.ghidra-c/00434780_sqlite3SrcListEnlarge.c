
uint * sqlite3SrcListEnlarge(undefined8 *param_1,uint *param_2,int param_3,int param_4)

{
  undefined8 uVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  
  uVar4 = *param_2;
  uVar8 = uVar4 + param_3;
  if (param_2[1] < uVar8) {
    if ((int)uVar8 < 200) {
      lVar6 = (long)param_3 + (long)(int)uVar4 * 2;
      if (200 < lVar6) {
        lVar6 = 200;
      }
      param_2 = (uint *)sqlite3DbRealloc(*param_1,param_2,(lVar6 + -1) * 0x70 + 0x78);
      if (param_2 != (uint *)0x0) {
        uVar4 = *param_2;
        param_2[1] = (uint)lVar6;
        uVar8 = uVar4 + param_3;
        goto LAB_004347f5;
      }
    }
    else {
      sqlite3ErrorMsg(param_1,"too many FROM clause terms, max: %d",200);
    }
    param_2 = (uint *)0x0;
  }
  else {
LAB_004347f5:
    if (param_4 <= (int)(uVar4 - 1)) {
      lVar7 = (long)(int)(uVar4 - 1);
      lVar6 = (long)(int)((uVar4 - 1) + param_3);
      puVar3 = param_2 + lVar7 * 0x1c + 2;
      do {
        uVar1 = *(undefined8 *)(puVar3 + 2);
        puVar2 = puVar3 + -0x1c;
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c) = *(undefined8 *)puVar3;
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 6);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 4) = *(undefined8 *)(puVar3 + 4);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 4 + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 10);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 8) = *(undefined8 *)(puVar3 + 8);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 8 + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 0xe);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0xc) = *(undefined8 *)(puVar3 + 0xc)
        ;
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0xc + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 0x12);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x10) =
             *(undefined8 *)(puVar3 + 0x10);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x10 + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 0x16);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x14) =
             *(undefined8 *)(puVar3 + 0x14);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x14 + 2) = uVar1;
        uVar1 = *(undefined8 *)(puVar3 + 0x1a);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x18) =
             *(undefined8 *)(puVar3 + 0x18);
        *(undefined8 *)(puVar3 + lVar7 * -0x1c + lVar6 * 0x1c + 0x18 + 2) = uVar1;
        puVar3 = puVar2;
      } while (puVar2 != param_2 + lVar7 * 0x1c + (ulong)((uVar4 - param_4) - 1) * -0x1c + -0x1a);
    }
    *param_2 = uVar8;
    memset(param_2 + (long)param_4 * 0x1c + 2,0,(long)param_3 * 0x70);
    iVar5 = param_3 + param_4;
    puVar3 = param_2 + (long)param_4 * 0x1c;
    if (0 < param_3) {
      do {
        param_4 = param_4 + 1;
        puVar3[0x12] = 0xffffffff;
        puVar3 = puVar3 + 0x1c;
      } while (param_4 < iVar5);
    }
  }
  return param_2;
}

