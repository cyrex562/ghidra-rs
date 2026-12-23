
void __cdecl `anonymous_namespace'::fallback_free(void *param_1)

{
  heap_node *phVar1;
  ushort uVar2;
  ushort *puVar3;
  heap_node *phVar4;
  heap_node *phVar5;
  
  phVar1 = (heap_node *)((longlong)param_1 + -4);
  std::__1::__libcpp_mutex_lock(&heap_mutex);
  if (freelist != (heap_node *)&freelist && freelist != (heap_node *)0x0) {
    phVar4 = (heap_node *)0x0;
    phVar5 = freelist;
    do {
      uVar2 = phVar5->len;
      if (phVar5 + uVar2 == phVar1) {
        phVar5->len = *(short *)((longlong)param_1 + -2) + uVar2;
        goto LAB_1400366a1;
      }
      if (phVar1 + *(ushort *)((longlong)param_1 + -2) == phVar5) {
        *(ushort *)((longlong)param_1 + -2) = *(ushort *)((longlong)param_1 + -2) + uVar2;
        if (phVar4 == (heap_node *)0x0) {
          freelist = phVar1;
          phVar1->next_node = phVar5->next_node;
        }
        else {
          phVar4->next_node = (ushort)((int)phVar1 + 0xbff90db0U >> 2);
        }
        goto LAB_1400366a1;
      }
      puVar3 = &phVar5->next_node;
      phVar4 = phVar5;
      phVar5 = (heap_node *)(heap + (ulonglong)*puVar3 * 4);
    } while (*puVar3 != 0x80);
  }
  phVar1->next_node = (ushort)((int)freelist + 0xbff90db0U >> 2);
  freelist = phVar1;
LAB_1400366a1:
  std::__1::__libcpp_mutex_unlock(&heap_mutex);
  return;
}

