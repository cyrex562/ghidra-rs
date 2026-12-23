
void FUN_14008bd60(longlong *param_1,longlong param_2)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong lVar5;
  int iVar6;
  longlong lVar7;
  
  lVar3 = *param_1;
  iVar6 = *(int *)(lVar3 + 0x28);
  if (0 < iVar6) {
    lVar7 = 0;
    do {
      if (*(longlong *)(*(longlong *)(lVar3 + 0x20) + 8 + lVar7 * 0x20) != 0) {
        if (param_2 != 0) {
          lVar5 = 0;
          do {
            bVar1 = *(byte *)(param_2 + lVar5);
            bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar3 + 0x20) + lVar7 * 0x20) + lVar5);
            if (bVar1 == bVar2) {
              if ((ulonglong)bVar1 == 0) break;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_14008bdc3;
            lVar5 = lVar5 + 1;
          } while( true );
        }
        plVar4 = (longlong *)param_1[0x14];
        if ((longlong *)param_1[0x14] == (longlong *)0x0) {
          plVar4 = param_1;
        }
        if (((*(uint *)((longlong)plVar4 + 0x74) >> ((uint)lVar7 & 0x1f) & 1) == 0) &&
           (*(uint *)((longlong)plVar4 + 0x74) =
                 *(uint *)((longlong)plVar4 + 0x74) | 1 << ((byte)lVar7 & 0x1f), lVar7 == 1)) {
          FUN_140020ab0(plVar4);
          iVar6 = *(int *)(lVar3 + 0x28);
        }
      }
LAB_14008bdc3:
      lVar7 = lVar7 + 1;
    } while (lVar7 < iVar6);
  }
  return;
}

