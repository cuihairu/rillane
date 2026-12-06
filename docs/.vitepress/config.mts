import { defineConfig, type DefaultTheme } from 'vitepress'

function locale(zh: boolean): DefaultTheme.Config {
  const prefix = zh ? '/zh' : ''
  const page = (text: string, path: string) => ({ text, link: `${prefix}${path}` })
  const architecture = [
    page(zh ? '总览' : 'Overview', '/architecture'),
    page(zh ? '主机网络' : 'Host networking', '/architecture/host-network'),
    page(zh ? '策略与配置' : 'Policy and configuration', '/architecture/policy-config'),
    page(zh ? '代理引擎' : 'Proxy engine', '/architecture/engine'),
    page(zh ? '流量分析' : 'Traffic analysis', '/architecture/traffic'),
    page(zh ? '应用控制' : 'Application control', '/architecture/control'),
    page(zh ? '交付与验收' : 'Delivery and acceptance', '/architecture/delivery'),
  ]
  const guides = [
    page(zh ? '平台支持与交付状态' : 'Platform support & delivery', '/platform-support'),
    page(zh ? '功能矩阵' : 'Feature matrix', '/feature-matrix'),
    page(zh ? '配置参考' : 'Configuration reference', '/config'),
    page(zh ? 'CLI 参考' : 'CLI reference', '/cli'),
    page(zh ? '安装、恢复与 Debug 示例' : 'Install, recover and Debug', '/usage-bridge'),
    page(zh ? '协议支持' : 'Protocol support', '/PROTOCOLS'),
    page(zh ? '订阅指南' : 'Subscription guide', '/subscription'),
    page(zh ? '系统路由与网络接管' : 'Network capture and routing', '/networking'),
    page(zh ? '可选 Mesh' : 'Optional Mesh', '/mesh'),
    page(zh ? 'Web 面板' : 'Web panel', '/panel'),
    page(zh ? 'Grafana 仪表板' : 'Grafana dashboard', '/grafana/README'),
    page(zh ? '验收证据' : 'Acceptance evidence', '/acceptance-evidence/README'),
  ]
  return {
    nav: [
      page(zh ? '首页' : 'Home', '/'),
      { text: zh ? '架构' : 'Architecture', items: architecture },
      { text: zh ? '使用参考' : 'Reference', items: guides },
      { text: 'GitHub', link: 'https://github.com/cuihairu/rillane' },
    ],
    sidebar: [
      { text: zh ? '分层架构' : 'Architecture', items: architecture },
      { text: zh ? '当前实现与使用参考' : 'Implementation and reference', items: guides },
    ],
    outline: { level: [2, 3], label: zh ? '本页目录' : 'On this page' },
    docFooter: { prev: zh ? '上一篇' : 'Previous', next: zh ? '下一篇' : 'Next' },
    returnToTopLabel: zh ? '回到顶部' : 'Back to top',
    sidebarMenuLabel: zh ? '菜单' : 'Menu',
    darkModeSwitchLabel: zh ? '主题' : 'Theme',
    lightModeSwitchTitle: zh ? '切换到浅色' : 'Switch to light theme',
    darkModeSwitchTitle: zh ? '切换到深色' : 'Switch to dark theme',
  }
}

export default defineConfig({
  lang: 'en-US',
  title: 'Rillane',
  description: 'Rillane architecture, platform support, proxy engine, and traffic diagnostics.',
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }],
    ['link', { rel: 'icon', type: 'image/png', sizes: '32x32', href: '/brand/v1/final/web/favicon-32.png' }],
    ['link', { rel: 'apple-touch-icon', sizes: '180x180', href: '/brand/v1/final/web/apple-touch-icon.png' }],
  ],
  locales: {
    root: { label: 'English', lang: 'en-US' },
    zh: { label: '简体中文', lang: 'zh-CN', link: '/zh/' },
  },
  themeConfig: {
    logo: '/logo.svg',
    siteTitle: 'Rillane',
    locales: { root: locale(false), zh: locale(true) },
  },
})
