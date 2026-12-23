
void * __cdecl `anonymous_namespace'::fallback_malloc(ulong64 param_1)

{
  ushort uVar1;
  ushort *puVar2;
  ulonglong uVar3;
  heap_node *phVar4;
  ulonglong uVar5;
  heap_node *phVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  std::__1::__libcpp_mutex_lock(&heap_mutex);
  if (freelist == (heap_node *)0x0) {
    freelist = (heap_node *)(heap + 0xc);
    heap[0xc] = -0x80;
    heap[0xd] = '\0';
    heap[0xe] = '}';
    heap[0xf] = '\0';
  }
  else if (freelist == (heap_node *)&freelist) goto LAB_1400364ca;
  uVar5 = param_1 + 3 >> 2;
  uVar3 = uVar5 + 1;
  phVar6 = (heap_node *)0x0;
  phVar4 = freelist;
  do {
    uVar1 = phVar4->len;
    uVar8 = (ulonglong)uVar1;
    uVar9 = (ulonglong)((uint)uVar1 - (int)uVar3 & 3);
    if (uVar8 <= uVar3) {
      uVar9 = 0;
    }
    uVar9 = uVar9 + uVar3;
    if (uVar9 < uVar8) {
      uVar7 = (uint)uVar1 - (int)uVar9;
      phVar4->len = (ushort)uVar7;
      uVar3 = (ulonglong)(uVar7 & 0xffff);
      phVar4[uVar3].next_node = 0;
      phVar4[uVar3].len = (ushort)uVar9;
      phVar4 = phVar4 + uVar3 + 1;
      goto LAB_140036515;
    }
    if (uVar5 < uVar8) {
      if (phVar6 == (heap_node *)0x0) {
        freelist = (heap_node *)(heap + (ulonglong)phVar4->next_node * 4);
      }
      else {
        phVar6->next_node = phVar4->next_node;
      }
      phVar4->next_node = 0;
      phVar4 = phVar4 + 1;
      goto LAB_140036515;
    }
    puVar2 = &phVar4->next_node;
    phVar6 = phVar4;
    phVar4 = (heap_node *)(heap + (ulonglong)*puVar2 * 4);
  } while (*puVar2 != 0x80);
LAB_1400364ca:
  phVar4 = (heap_node *)0x0;
LAB_140036515:
  std::__1::__libcpp_mutex_unlock(&heap_mutex);
  return phVar4;
}

