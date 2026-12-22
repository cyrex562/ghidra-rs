
undefined4 whereLoopInsert(long *param_1,undefined8 *param_2)

{
  char cVar1;
  short sVar2;
  uint uVar3;
  undefined8 uVar4;
  long lVar5;
  void *__dest;
  short sVar6;
  int iVar7;
  undefined8 *puVar8;
  undefined1 (*pauVar9) [16];
  undefined1 (*pauVar10) [16];
  undefined4 uVar11;
  long lVar12;
  
  if (*(int *)((long)param_1 + 0x2c) == 0) {
    if ((undefined2 *)param_1[4] != (undefined2 *)0x0) {
      *(undefined2 *)param_1[4] = 0;
    }
    uVar11 = 0x65;
  }
  else {
    puVar8 = (undefined8 *)*param_1;
    uVar4 = *(undefined8 *)*puVar8;
    *(int *)((long)param_1 + 0x2c) = *(int *)((long)param_1 + 0x2c) + -1;
    if (((*(byte *)((long)param_2 + 0x29) & 2) != 0) && (lVar12 = puVar8[10], lVar12 != 0)) {
      cVar1 = *(char *)(param_2 + 2);
LAB_0040f399:
      do {
        if ((*(char *)(lVar12 + 0x10) == cVar1) && ((*(byte *)(lVar12 + 0x29) & 2) != 0)) {
          iVar7 = whereLoopCheaperProperSubset(lVar12,param_2);
          if (iVar7 == 0) {
            iVar7 = whereLoopCheaperProperSubset(param_2,lVar12);
            if (iVar7 != 0) {
              sVar6 = *(short *)((long)param_2 + 0x14);
              if (*(short *)((long)param_2 + 0x14) < *(short *)(lVar12 + 0x14)) {
                sVar6 = *(short *)(lVar12 + 0x14);
              }
              sVar2 = *(short *)(lVar12 + 0x16);
              lVar12 = *(long *)(lVar12 + 0x40);
              *(short *)((long)param_2 + 0x14) = sVar6;
              sVar6 = *(short *)((long)param_2 + 0x16);
              if (*(short *)((long)param_2 + 0x16) <= sVar2) {
                sVar6 = sVar2 + 1;
              }
              *(short *)((long)param_2 + 0x16) = sVar6;
              if (lVar12 == 0) break;
              goto LAB_0040f399;
            }
          }
          else {
            sVar6 = *(short *)((long)param_2 + 0x14);
            if (*(short *)(lVar12 + 0x14) < *(short *)((long)param_2 + 0x14)) {
              sVar6 = *(short *)(lVar12 + 0x14);
            }
            sVar2 = *(short *)(lVar12 + 0x16);
            *(short *)((long)param_2 + 0x14) = sVar6;
            sVar6 = *(short *)((long)param_2 + 0x16);
            if (sVar2 <= *(short *)((long)param_2 + 0x16)) {
              sVar6 = sVar2 + -1;
            }
            *(short *)((long)param_2 + 0x16) = sVar6;
          }
        }
        lVar12 = *(long *)(lVar12 + 0x40);
      } while (lVar12 != 0);
    }
    if (param_1[4] == 0) {
      puVar8 = (undefined8 *)whereLoopFindLesser(puVar8 + 10,param_2);
      if (puVar8 != (undefined8 *)0x0) {
        pauVar10 = (undefined1 (*) [16])*puVar8;
        if (pauVar10 == (undefined1 (*) [16])0x0) {
          pauVar10 = (undefined1 (*) [16])sqlite3DbMallocRawNN(uVar4,0x60);
          *puVar8 = pauVar10;
          if (pauVar10 == (undefined1 (*) [16])0x0) {
            return 7;
          }
          *(undefined4 *)(pauVar10[2] + 8) = 0;
          *(undefined1 **)(pauVar10[3] + 8) = pauVar10[4] + 8;
          *(undefined2 *)(pauVar10[2] + 0xc) = 0;
          *(undefined2 *)pauVar10[3] = 3;
          *(undefined8 *)pauVar10[4] = 0;
        }
        else if (*(long *)pauVar10[4] != 0) {
          pauVar9 = pauVar10 + 4;
          do {
            pauVar9 = (undefined1 (*) [16])whereLoopFindLesser(pauVar9,param_2);
            if ((pauVar9 == (undefined1 (*) [16])0x0) || (lVar12 = *(long *)*pauVar9, lVar12 == 0))
            break;
            lVar5 = *(long *)(lVar12 + 0x38);
            *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar12 + 0x40);
            if (lVar5 != lVar12 + 0x48) {
              sqlite3DbFreeNN(uVar4);
            }
            whereLoopClearUnion(uVar4,lVar12);
            *(long *)(lVar12 + 0x38) = lVar12 + 0x48;
            *(undefined2 *)(lVar12 + 0x2c) = 0;
            *(undefined2 *)(lVar12 + 0x30) = 3;
            *(undefined4 *)(lVar12 + 0x28) = 0;
            sqlite3DbFreeNN(uVar4,lVar12);
          } while (*(long *)*pauVar9 != 0);
        }
        whereLoopClearUnion(uVar4,pauVar10);
        iVar7 = whereLoopResize(uVar4,pauVar10,*(undefined2 *)((long)param_2 + 0x2c));
        if (iVar7 == 0) {
          uVar4 = param_2[1];
          __dest = *(void **)(pauVar10[3] + 8);
          *(undefined8 *)*pauVar10 = *param_2;
          *(undefined8 *)(*pauVar10 + 8) = uVar4;
          uVar4 = param_2[3];
          *(undefined8 *)pauVar10[1] = param_2[2];
          *(undefined8 *)(pauVar10[1] + 8) = uVar4;
          uVar4 = param_2[5];
          *(undefined8 *)pauVar10[2] = param_2[4];
          *(undefined8 *)(pauVar10[2] + 8) = uVar4;
          memcpy(__dest,(void *)param_2[7],(ulong)*(ushort *)(pauVar10[2] + 0xc) << 3);
          if ((*(uint *)(param_2 + 5) & 0x400) == 0) {
            if ((*(uint *)(param_2 + 5) & 0x4000) != 0) {
              param_2[4] = 0;
            }
            uVar3 = *(uint *)(pauVar10[2] + 8);
          }
          else {
            uVar3 = *(uint *)(pauVar10[2] + 8);
            *(undefined1 *)((long)param_2 + 0x1c) = 0;
          }
          uVar11 = 0;
          if ((uVar3 & 0x400) != 0) {
            return 0;
          }
        }
        else {
          uVar11 = 7;
          *pauVar10 = (undefined1  [16])0x0;
          pauVar10[1] = (undefined1  [16])0x0;
          pauVar10[2] = (undefined1  [16])0x0;
        }
        if (*(long *)pauVar10[2] == 0) {
          return uVar11;
        }
        if ((~*(byte *)(*(long *)pauVar10[2] + 99) & 3) == 0) {
          *(undefined8 *)pauVar10[2] = 0;
          return uVar11;
        }
        return uVar11;
      }
    }
    else if (*(short *)((long)param_2 + 0x2c) != 0) {
      whereOrInsert_isra_0
                (param_1[4],*param_2,(int)*(short *)((long)param_2 + 0x14),
                 (int)*(short *)((long)param_2 + 0x16));
    }
    uVar11 = 0;
  }
  return uVar11;
}

