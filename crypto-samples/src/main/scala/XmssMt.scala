package crypto.xmssmt

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.xmss.XMSSMT
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator
import org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTPublicKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner
import org.bouncycastle.pqc.jcajce.interfaces.XMSSMTPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.XMSSMTParameterSpec

object XmssMtSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def xmssmtWithJcaBouncyCastlePqcProvider(): Boolean = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(new XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHA256), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("XMSSMT-SHA256", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val verifier = Signature.getInstance("XMSSMT-SHA256", "BCPQC")
    verifier.initVerify(keyPair.getPublic)
    verifier.update(message)
    verifier.verify(signature)
  }

  def xmssmtWithJcaPredefinedParameterSet(): Long = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(XMSSMTParameterSpec.XMSSMT_SHA2_20d4_256)
    val keyPair = keyPairGenerator.generateKeyPair()

    val privateKey = keyPair.getPrivate.asInstanceOf[XMSSMTPrivateKey]
    val shard = privateKey.extractKeyShard(16)
    val signer = Signature.getInstance("SHA256withXMSSMT", "BCPQC")
    signer.initSign(shard)
    signer.update(message)
    signer.sign()
    privateKey.getUsagesRemaining
  }

  def xmssmtWithJcaKeyFactory(): Boolean = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(new XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHAKE256), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val keyFactory = KeyFactory.getInstance("XMSSMT", "BCPQC")
    val privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate.getEncoded))
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))

    val signer = Signature.getInstance("XMSSMT", "BCPQC")
    signer.initSign(privateKey)
    signer.update(message)
    val signature = signer.sign()

    val verifier = Signature.getInstance("XMSSMT", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def xmssmtWithBouncyCastleLightweight(): Boolean = {
    val parameters = new XMSSMTParameters(20, 10, new SHA256Digest())
    val keyPairGenerator = new XMSSMTKeyPairGenerator()
    keyPairGenerator.init(new XMSSMTKeyGenerationParameters(parameters, new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new XMSSMTSigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[XMSSMTPrivateKeyParameters])
    val signature = signer.generateSignature(message)
    val nextPrivateKey = signer.getUpdatedPrivateKey.asInstanceOf[XMSSMTPrivateKeyParameters]
    require(nextPrivateKey.getUsagesRemaining > 0)

    val verifier = new XMSSMTSigner()
    verifier.init(false, keyPair.getPublic.asInstanceOf[XMSSMTPublicKeyParameters])
    verifier.verifySignature(message, signature)
  }

  def xmssmtWithBouncyCastleLowLevelEngine(): Boolean = {
    val xmssMt = new XMSSMT(new XMSSMTParameters(20, 10, new SHAKEDigest(128)), new SecureRandom())
    xmssMt.generateKeys()
    val signature = xmssMt.sign(message)
    xmssMt.verifySignature(message, signature, xmssMt.exportPublicKey())
  }

  def xmssmtWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(new XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHA256), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val contentSigner = new JcaContentSignerBuilder("XMSSMT-SHA256").setProvider("BCPQC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample XMSSMT Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }
}
