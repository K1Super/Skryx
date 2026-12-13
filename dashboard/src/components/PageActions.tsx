import React, { createContext, useContext } from 'react'
import { createPortal } from 'react-dom'

const PageActionsContext = createContext<HTMLElement | null>(null)

/** 提供顶部状态栏右侧的操作槽位，槽位未就绪时不渲染 */
export const PageActionsProvider: React.FC<{
  container: HTMLElement | null
  children: React.ReactNode
}> = ({ container, children }) => (
  <PageActionsContext.Provider value={container}>
    {children}
  </PageActionsContext.Provider>
)

/** 将页面级操作渲染到顶部状态栏右侧，保持页面自身的状态与事件 */
const PageActions: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const container = useContext(PageActionsContext)
  return container ? createPortal(children, container) : null
}

export default PageActions
