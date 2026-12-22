
/* WARNING: Removing unreachable block (ram,0x0023b4a4) */
/* WARNING: Removing unreachable block (ram,0x0023b628) */
/* WARNING: Removing unreachable block (ram,0x0023b668) */
/* WARNING: Removing unreachable block (ram,0x0023b5f4) */
/* WARNING: Removing unreachable block (ram,0x0023b67c) */
/* WARNING: Removing unreachable block (ram,0x0023b554) */

void * memset(void *__s,int __c,size_t __n)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined1 uVar4;
  ulonglong uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  longlong lVar8;
  undefined1 uVar9;
  undefined1 uVar10;
  undefined1 uVar11;
  
  uVar5 = (ulonglong)__n;
  uVar7 = (ulonglong)__c;
  if (0x10 < uVar5) {
    lVar8 = (uVar7 & 0xff) * 0x101010101010101;
    *(char *)((longlong)__s + 7) = (char)lVar8;
    uVar9 = (undefined1)((ulonglong)lVar8 >> 8);
    *(undefined1 *)((longlong)__s + 6) = uVar9;
    uVar10 = (undefined1)((ulonglong)lVar8 >> 0x10);
    *(undefined1 *)((longlong)__s + 5) = uVar10;
    uVar11 = (undefined1)((ulonglong)lVar8 >> 0x18);
    *(undefined1 *)((longlong)__s + 4) = uVar11;
    uVar1 = (undefined1)((ulonglong)lVar8 >> 0x20);
    *(undefined1 *)((longlong)__s + 3) = uVar1;
    uVar2 = (undefined1)((ulonglong)lVar8 >> 0x28);
    *(undefined1 *)((longlong)__s + 2) = uVar2;
    uVar3 = (undefined1)((ulonglong)lVar8 >> 0x30);
    *(undefined1 *)((longlong)__s + 1) = uVar3;
    uVar4 = (undefined1)((ulonglong)lVar8 >> 0x38);
    *(undefined1 *)__s = uVar4;
    plVar6 = (longlong *)((ulonglong)__s & 0xfffffffffffffff8);
    uVar7 = (longlong)__s + (uVar5 - (longlong)plVar6) + -9 >> 3;
    do {
      plVar6 = plVar6 + 1;
      *plVar6 = lVar8;
      uVar7 = uVar7 - 1;
    } while (uVar7 != 0);
    *(char *)((longlong)__s + (uVar5 - 1)) = (char)lVar8;
    *(undefined1 *)((longlong)__s + (uVar5 - 2)) = uVar9;
    *(undefined1 *)((longlong)__s + (uVar5 - 3)) = uVar10;
    *(undefined1 *)((longlong)__s + (uVar5 - 4)) = uVar11;
    *(undefined1 *)((longlong)__s + (uVar5 - 5)) = uVar1;
    *(undefined1 *)((longlong)__s + (uVar5 - 6)) = uVar2;
    *(undefined1 *)((longlong)__s + (uVar5 - 7)) = uVar3;
    *(undefined1 *)((longlong)__s + (uVar5 - 8)) = uVar4;
    return __s;
  }
  if (uVar5 != 0) {
    if (4 < uVar5) {
      if (uVar5 < 9) {
        lVar8 = (uVar7 & 0xff) * 0x1010101;
        *(char *)((longlong)__s + 3) = (char)lVar8;
        uVar1 = (undefined1)((ulonglong)lVar8 >> 8);
        *(undefined1 *)((longlong)__s + 2) = uVar1;
        uVar2 = (undefined1)((ulonglong)lVar8 >> 0x10);
        *(undefined1 *)((longlong)__s + 1) = uVar2;
        uVar3 = (undefined1)((ulonglong)lVar8 >> 0x18);
        *(undefined1 *)__s = uVar3;
        *(undefined1 *)((longlong)__s + (uVar5 - 2)) = uVar1;
        *(char *)((longlong)__s + (uVar5 - 1)) = (char)lVar8;
        *(undefined1 *)((longlong)__s + (uVar5 - 4)) = uVar3;
        *(undefined1 *)((longlong)__s + (uVar5 - 3)) = uVar2;
        return __s;
      }
      lVar8 = (uVar7 & 0xff) * 0x101010101010101;
      *(char *)((longlong)__s + 7) = (char)lVar8;
      uVar9 = (undefined1)((ulonglong)lVar8 >> 8);
      *(undefined1 *)((longlong)__s + 6) = uVar9;
      uVar10 = (undefined1)((ulonglong)lVar8 >> 0x10);
      *(undefined1 *)((longlong)__s + 5) = uVar10;
      uVar11 = (undefined1)((ulonglong)lVar8 >> 0x18);
      *(undefined1 *)((longlong)__s + 4) = uVar11;
      uVar1 = (undefined1)((ulonglong)lVar8 >> 0x20);
      *(undefined1 *)((longlong)__s + 3) = uVar1;
      uVar2 = (undefined1)((ulonglong)lVar8 >> 0x28);
      *(undefined1 *)((longlong)__s + 2) = uVar2;
      uVar3 = (undefined1)((ulonglong)lVar8 >> 0x30);
      *(undefined1 *)((longlong)__s + 1) = uVar3;
      uVar4 = (undefined1)((ulonglong)lVar8 >> 0x38);
      *(undefined1 *)__s = uVar4;
      *(undefined1 *)((longlong)__s + (uVar5 - 2)) = uVar9;
      *(char *)((longlong)__s + (uVar5 - 1)) = (char)lVar8;
      *(undefined1 *)((longlong)__s + (uVar5 - 4)) = uVar11;
      *(undefined1 *)((longlong)__s + (uVar5 - 3)) = uVar10;
      *(undefined1 *)((longlong)__s + (uVar5 - 6)) = uVar2;
      *(undefined1 *)((longlong)__s + (uVar5 - 5)) = uVar1;
      *(undefined1 *)((longlong)__s + (uVar5 - 8)) = uVar4;
      *(undefined1 *)((longlong)__s + (uVar5 - 7)) = uVar3;
      return __s;
    }
    uVar1 = (undefined1)__c;
    if (2 < uVar5) {
      *(undefined1 *)((longlong)__s + 1) = uVar1;
      uVar2 = (undefined1)((uVar7 & 0xff) / 1);
      *(undefined1 *)__s = uVar2;
      *(undefined1 *)((longlong)__s + (uVar5 - 1)) = uVar1;
      *(undefined1 *)((longlong)__s + (uVar5 - 2)) = uVar2;
      return __s;
    }
    *(undefined1 *)__s = uVar1;
    *(undefined1 *)((longlong)__s + (uVar5 - 1)) = uVar1;
  }
  return __s;
}

